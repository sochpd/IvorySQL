/*-------------------------------------------------------------------------
 *
 * mysql_protocol.c
 *	  Minimal MySQL wire protocol handler.
 *
 * This handler is intentionally limited to the network protocol surface:
 * handshake, login packet parsing, and basic command replies.  It does not
 * route SQL through a MySQL parser.
 *
 * Portions Copyright (c) 2023-2026, IvorySQL Global Development Team
 *
 * src/backend/postmaster/mysql_protocol.c
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <unistd.h>

#include "libpq/libpq.h"
#include "libpq/libpq-be.h"
#include "miscadmin.h"
#include "postmaster/mysql_protocol.h"
#include "storage/ipc.h"
#include "utils/memutils.h"

#define MYSQL_DEFAULT_SERVER_VERSION	"5.7.44-IvorySQL"
#define MYSQL_MAX_PACKET_LENGTH		(16 * 1024 * 1024 - 1)

#define MYSQL_COM_QUIT				0x01
#define MYSQL_COM_INIT_DB			0x02
#define MYSQL_COM_QUERY				0x03
#define MYSQL_COM_FIELD_LIST		0x04
#define MYSQL_COM_PING				0x0e

#define MYSQL_CLIENT_LONG_PASSWORD			0x00000001UL
#define MYSQL_CLIENT_LONG_FLAG				0x00000004UL
#define MYSQL_CLIENT_CONNECT_WITH_DB		0x00000008UL
#define MYSQL_CLIENT_PROTOCOL_41			0x00000200UL
#define MYSQL_CLIENT_TRANSACTIONS			0x00002000UL
#define MYSQL_CLIENT_SECURE_CONNECTION		0x00008000UL
#define MYSQL_CLIENT_MULTI_RESULTS			0x00020000UL
#define MYSQL_CLIENT_PLUGIN_AUTH			0x00080000UL
#define MYSQL_CLIENT_CONNECT_ATTRS			0x00100000UL
#define MYSQL_CLIENT_PLUGIN_AUTH_LENENC_DATA 0x00200000UL
#define MYSQL_CLIENT_DEPRECATE_EOF			0x01000000UL

#define MYSQL_SERVER_STATUS_AUTOCOMMIT		0x0002

int			MySQLPortNumber = 0;

typedef struct MySQLProtocolState
{
	uint8		sequence_id;
	uint32		client_capabilities;
} MySQLProtocolState;

static MySQLProtocolState *mysql_state = NULL;

static Port *mysql_init(ClientSocket *client_sock);
static int	mysql_startup(Port *port);
static void mysql_mainfunc(Port *port);
static void mysql_comm_reset(void);
static bool mysql_is_reading_msg(void);

static int	mysql_read_bytes(Port *port, char *buf, size_t len);
static int	mysql_write_bytes(Port *port, const char *buf, size_t len);
static int	mysql_read_packet(Port *port, StringInfoData *payload);
static void mysql_send_packet(Port *port, const char *payload, size_t len);
static void mysql_send_handshake(Port *port);
static void mysql_send_ok(Port *port);
static void mysql_send_error(Port *port, int errcode, const char *message);
static bool mysql_parse_login_packet(Port *port, const char *payload, int len);
static void mysql_write_lenenc_int(StringInfo buf, uint64 value);
static bool mysql_read_lenenc_int(const char **cursor, const char *end,
								  uint64 *value);
static char *mysql_read_cstring(const char **cursor, const char *end);

static const ProtocolInterface mysql_protocol_handler = {
	.kind = PROTOCOL_KIND_EXTERNAL,
	.name = "mysql",
	.accept = NULL,
	.init = mysql_init,
	.startup = mysql_startup,
	.mainfunc = mysql_mainfunc,
	.read_command = NULL,
	.end_command = NULL,
	.send_cancel_key = NULL,
	.comm_reset = mysql_comm_reset,
	.is_reading_msg = mysql_is_reading_msg,
	.send_ready_for_query = NULL,
	.report_param_status = NULL,
};

const ProtocolInterface *
GetMySQLProtocolHandler(void)
{
	return &mysql_protocol_handler;
}

static Port *
mysql_init(ClientSocket *client_sock)
{
	Port	   *port;

	port = pq_init(client_sock);
	port->protocol_handler = GetMySQLProtocolHandler();
	port->connmode = 'm';
	port->noblock = false;

	mysql_state = MemoryContextAllocZero(TopMemoryContext,
										 sizeof(MySQLProtocolState));
	return port;
}

static int
mysql_startup(Port *port)
{
	StringInfoData payload;

	mysql_send_handshake(port);

	initStringInfo(&payload);
	if (mysql_read_packet(port, &payload) != STATUS_OK)
		return STATUS_ERROR;

	if (!mysql_parse_login_packet(port, payload.data, payload.len))
	{
		mysql_send_error(port, 1045, "Access denied");
		pfree(payload.data);
		return STATUS_ERROR;
	}

	mysql_send_ok(port);
	pfree(payload.data);

	return STATUS_OK;
}

static void
mysql_mainfunc(Port *port)
{
	StringInfoData payload;

	for (;;)
	{
		uint8		command;

		initStringInfo(&payload);
		mysql_state->sequence_id = 0;

		if (mysql_read_packet(port, &payload) != STATUS_OK)
			proc_exit(0);

		if (payload.len < 1)
		{
			mysql_send_error(port, 1047, "Malformed packet");
			pfree(payload.data);
			continue;
		}

		command = (uint8) payload.data[0];

		switch (command)
		{
			case MYSQL_COM_QUIT:
				pfree(payload.data);
				proc_exit(0);
				break;

			case MYSQL_COM_PING:
				mysql_send_ok(port);
				break;

			case MYSQL_COM_INIT_DB:
				if (payload.len > 1)
				{
					pfree(port->database_name);
					port->database_name = MemoryContextStrdup(TopMemoryContext,
															  payload.data + 1);
				}
				mysql_send_ok(port);
				break;

			case MYSQL_COM_QUERY:
				mysql_send_ok(port);
				break;

			case MYSQL_COM_FIELD_LIST:
				mysql_send_error(port, 1105, "COM_FIELD_LIST is not supported yet");
				break;

			default:
				mysql_send_error(port, 1105, "MySQL command is not supported yet");
				break;
		}

		pfree(payload.data);
	}
}

static void
mysql_comm_reset(void)
{
}

static bool
mysql_is_reading_msg(void)
{
	return false;
}

static int
mysql_read_bytes(Port *port, char *buf, size_t len)
{
	while (len > 0)
	{
		ssize_t		nread;

		nread = secure_read(port, buf, len);
		if (nread > 0)
		{
			buf += nread;
			len -= nread;
		}
		else if (nread == 0)
			return EOF;
		else
		{
			if (errno == EINTR)
				continue;

			ereport(COMMERROR,
					(errcode_for_socket_access(),
					 errmsg("could not receive MySQL packet from client: %m")));
			return EOF;
		}
	}

	return 0;
}

static int
mysql_write_bytes(Port *port, const char *buf, size_t len)
{
	while (len > 0)
	{
		ssize_t		nwritten;

		nwritten = secure_write(port, buf, len);
		if (nwritten > 0)
		{
			buf += nwritten;
			len -= nwritten;
		}
		else if (nwritten < 0 && errno == EINTR)
			continue;
		else
		{
			ereport(COMMERROR,
					(errcode_for_socket_access(),
					 errmsg("could not send MySQL packet to client: %m")));
			return EOF;
		}
	}

	return 0;
}

static int
mysql_read_packet(Port *port, StringInfoData *payload)
{
	char		header[4];
	uint32		len;
	uint8		seq;

	if (mysql_read_bytes(port, header, sizeof(header)) != 0)
		return STATUS_ERROR;

	len = ((uint8) header[0]) |
		(((uint8) header[1]) << 8) |
		(((uint8) header[2]) << 16);
	seq = (uint8) header[3];

	if (mysql_state != NULL && seq != mysql_state->sequence_id)
		ereport(ERROR,
				(errmsg("unexpected MySQL packet sequence number %u, expected %u",
						seq, mysql_state->sequence_id)));

	if (len > MYSQL_MAX_PACKET_LENGTH)
		ereport(ERROR,
				(errmsg("MySQL packet length %u exceeds maximum supported length",
						len)));

	mysql_state->sequence_id++;
	enlargeStringInfo(payload, len + 1);
	if (len > 0 &&
		mysql_read_bytes(port, payload->data + payload->len, len) != 0)
		return STATUS_ERROR;

	payload->len += len;
	payload->data[payload->len] = '\0';
	return STATUS_OK;
}

static void
mysql_send_packet(Port *port, const char *payload, size_t len)
{
	char		header[4];

	header[0] = len & 0xff;
	header[1] = (len >> 8) & 0xff;
	header[2] = (len >> 16) & 0xff;
	header[3] = mysql_state != NULL ? mysql_state->sequence_id++ : 0;

	if (mysql_write_bytes(port, header, sizeof(header)) != 0 ||
		mysql_write_bytes(port, payload, len) != 0)
		proc_exit(1);
}

static void
mysql_send_handshake(Port *port)
{
	StringInfoData payload;
	const char *server_version = MYSQL_DEFAULT_SERVER_VERSION;
	const char *auth_plugin = "mysql_native_password";
	const char auth_seed[] = "IvorySQLMySQLSeed0001";
	uint32		capabilities;
	uint8		charset = 45;	/* utf8mb4_general_ci */
	uint16		status = MYSQL_SERVER_STATUS_AUTOCOMMIT;
	uint8		auth_len = 21;

	capabilities = MYSQL_CLIENT_LONG_PASSWORD |
		MYSQL_CLIENT_LONG_FLAG |
		MYSQL_CLIENT_CONNECT_WITH_DB |
		MYSQL_CLIENT_PROTOCOL_41 |
		MYSQL_CLIENT_TRANSACTIONS |
		MYSQL_CLIENT_SECURE_CONNECTION |
		MYSQL_CLIENT_MULTI_RESULTS |
		MYSQL_CLIENT_PLUGIN_AUTH |
		MYSQL_CLIENT_CONNECT_ATTRS |
		MYSQL_CLIENT_PLUGIN_AUTH_LENENC_DATA |
		MYSQL_CLIENT_DEPRECATE_EOF;

	initStringInfo(&payload);
	appendStringInfoChar(&payload, 10);
	appendBinaryStringInfo(&payload, server_version, strlen(server_version) + 1);
	appendBinaryStringInfo(&payload, (char *) &MyProcPid, 4);
	appendBinaryStringInfo(&payload, auth_seed, 8);
	appendStringInfoChar(&payload, 0);
	appendStringInfoChar(&payload, capabilities & 0xff);
	appendStringInfoChar(&payload, (capabilities >> 8) & 0xff);
	appendStringInfoChar(&payload, charset);
	appendStringInfoChar(&payload, status & 0xff);
	appendStringInfoChar(&payload, (status >> 8) & 0xff);
	appendStringInfoChar(&payload, (capabilities >> 16) & 0xff);
	appendStringInfoChar(&payload, (capabilities >> 24) & 0xff);
	appendStringInfoChar(&payload, auth_len);
	appendStringInfoSpaces(&payload, 10);
	appendBinaryStringInfo(&payload, auth_seed + 8, 12);
	appendStringInfoChar(&payload, 0);
	appendBinaryStringInfo(&payload, auth_plugin, strlen(auth_plugin) + 1);

	mysql_state->sequence_id = 0;
	mysql_send_packet(port, payload.data, payload.len);
	pfree(payload.data);
}

static void
mysql_send_ok(Port *port)
{
	StringInfoData payload;
	uint16		status = MYSQL_SERVER_STATUS_AUTOCOMMIT;
	uint16		warnings = 0;

	initStringInfo(&payload);
	appendStringInfoChar(&payload, 0x00);
	mysql_write_lenenc_int(&payload, 0);
	mysql_write_lenenc_int(&payload, 0);
	appendStringInfoChar(&payload, status & 0xff);
	appendStringInfoChar(&payload, (status >> 8) & 0xff);
	appendStringInfoChar(&payload, warnings & 0xff);
	appendStringInfoChar(&payload, (warnings >> 8) & 0xff);

	mysql_send_packet(port, payload.data, payload.len);
	pfree(payload.data);
}

static void
mysql_send_error(Port *port, int errcode, const char *message)
{
	StringInfoData payload;
	uint16		code = (uint16) errcode;

	initStringInfo(&payload);
	appendStringInfoChar(&payload, 0xff);
	appendStringInfoChar(&payload, code & 0xff);
	appendStringInfoChar(&payload, (code >> 8) & 0xff);
	appendStringInfoChar(&payload, '#');
	appendBinaryStringInfo(&payload, "HY000", 5);
	appendBinaryStringInfo(&payload, message, strlen(message));

	mysql_send_packet(port, payload.data, payload.len);
	pfree(payload.data);
}

static bool
mysql_parse_login_packet(Port *port, const char *payload, int len)
{
	const char *cursor = payload;
	const char *end = payload + len;
	char	   *user;
	char	   *database = NULL;
	uint32		capabilities;
	uint32		max_packet_size;
	uint8		charset;

	if (len < 36)
		return false;

	capabilities = ((uint8) cursor[0]) |
		(((uint8) cursor[1]) << 8) |
		(((uint8) cursor[2]) << 16) |
		(((uint8) cursor[3]) << 24);
	cursor += 4;

	if ((capabilities & MYSQL_CLIENT_PROTOCOL_41) == 0)
		return false;

	max_packet_size = ((uint8) cursor[0]) |
		(((uint8) cursor[1]) << 8) |
		(((uint8) cursor[2]) << 16) |
		(((uint8) cursor[3]) << 24);
	(void) max_packet_size;
	cursor += 4;

	charset = (uint8) *cursor++;
	(void) charset;
	cursor += 23;

	user = mysql_read_cstring(&cursor, end);
	if (user == NULL || user[0] == '\0')
		return false;

	if (capabilities & MYSQL_CLIENT_PLUGIN_AUTH_LENENC_DATA)
	{
		uint64		auth_len;

		if (!mysql_read_lenenc_int(&cursor, end, &auth_len) ||
			auth_len > (uint64) (end - cursor))
			return false;
		cursor += auth_len;
	}
	else if (capabilities & MYSQL_CLIENT_SECURE_CONNECTION)
	{
		uint8		auth_len;

		if (cursor >= end)
			return false;
		auth_len = (uint8) *cursor++;
		if (auth_len > (uint8) (end - cursor))
			return false;
		cursor += auth_len;
	}
	else
	{
		char	   *unused_auth;

		unused_auth = mysql_read_cstring(&cursor, end);
		if (unused_auth == NULL)
			return false;
	}

	if (capabilities & MYSQL_CLIENT_CONNECT_WITH_DB)
		database = mysql_read_cstring(&cursor, end);

	port->user_name = MemoryContextStrdup(TopMemoryContext, user);
	port->database_name = MemoryContextStrdup(TopMemoryContext,
											  database != NULL && database[0] != '\0' ?
											  database : "postgres");
	port->cmdline_options = NULL;
	port->guc_options = NIL;
	port->application_name = NULL;

	mysql_state->client_capabilities = capabilities;
	return true;
}

static void
mysql_write_lenenc_int(StringInfo buf, uint64 value)
{
	if (value < 251)
		appendStringInfoChar(buf, value);
	else if (value < 65536)
	{
		appendStringInfoChar(buf, 0xfc);
		appendStringInfoChar(buf, value & 0xff);
		appendStringInfoChar(buf, (value >> 8) & 0xff);
	}
	else if (value < 16777216)
	{
		appendStringInfoChar(buf, 0xfd);
		appendStringInfoChar(buf, value & 0xff);
		appendStringInfoChar(buf, (value >> 8) & 0xff);
		appendStringInfoChar(buf, (value >> 16) & 0xff);
	}
	else
	{
		appendStringInfoChar(buf, 0xfe);
		for (int i = 0; i < 8; i++)
			appendStringInfoChar(buf, (value >> (8 * i)) & 0xff);
	}
}

static bool
mysql_read_lenenc_int(const char **cursor, const char *end, uint64 *value)
{
	uint8		first;

	if (*cursor >= end)
		return false;

	first = (uint8) *(*cursor)++;
	if (first < 0xfb)
	{
		*value = first;
		return true;
	}
	else if (first == 0xfc)
	{
		if (end - *cursor < 2)
			return false;
		*value = ((uint8) (*cursor)[0]) |
			(((uint8) (*cursor)[1]) << 8);
		*cursor += 2;
		return true;
	}
	else if (first == 0xfd)
	{
		if (end - *cursor < 3)
			return false;
		*value = ((uint8) (*cursor)[0]) |
			(((uint8) (*cursor)[1]) << 8) |
			(((uint8) (*cursor)[2]) << 16);
		*cursor += 3;
		return true;
	}
	else if (first == 0xfe)
	{
		if (end - *cursor < 8)
			return false;
		*value = 0;
		for (int i = 0; i < 8; i++)
			*value |= ((uint64) (uint8) (*cursor)[i]) << (8 * i);
		*cursor += 8;
		return true;
	}

	return false;
}

static char *
mysql_read_cstring(const char **cursor, const char *end)
{
	const char *start = *cursor;
	size_t		len;

	while (*cursor < end && **cursor != '\0')
		(*cursor)++;

	if (*cursor >= end)
		return NULL;

	len = *cursor - start;
	(*cursor)++;

	return pnstrdup(start, len);
}
