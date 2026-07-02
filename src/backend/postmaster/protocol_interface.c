/*-------------------------------------------------------------------------
 *
 * protocol_interface.c
 *	  Backend wire protocol dispatch hooks.
 *
 * Portions Copyright (c) 1996-2026, PostgreSQL Global Development Group
 * Portions Copyright (c) 2023-2026, IvorySQL Global Development Team
 *
 * src/backend/postmaster/protocol_interface.c
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "libpq/libpq.h"
#include "libpq/pqformat.h"
#include "libpq/protocol.h"
#include "miscadmin.h"
#include "postmaster/protocol_interface.h"
#include "tcop/tcopprot.h"

typedef struct ProtocolListenEntry
{
	bool		in_use;
	pgsocket	server_fd;
	const ProtocolInterface *handler;
} ProtocolListenEntry;

static ProtocolListenEntry protocol_listeners[64];

static Port *standard_init(ClientSocket *client_sock);
static int	standard_accept(pgsocket server_fd, ClientSocket *client_sock);
static void standard_mainfunc(Port *port);
static void standard_send_cancel_key(int pid);
static void standard_end_command(const QueryCompletion *qc, CommandDest dest);
static void standard_comm_reset(void);
static bool standard_is_reading_msg(void);
static void standard_send_ready_for_query(CommandDest dest);
static void standard_report_param_status(const char *name, char *val);

static const ProtocolInterface standard_protocol_handler = {
	.kind = PROTOCOL_KIND_POSTGRES,
	.name = "postgres",
	.accept = standard_accept,
	.init = standard_init,
	.startup = NULL,
	.mainfunc = standard_mainfunc,
	.read_command = NULL,
	.end_command = standard_end_command,
	.send_cancel_key = standard_send_cancel_key,
	.comm_reset = standard_comm_reset,
	.is_reading_msg = standard_is_reading_msg,
	.send_ready_for_query = standard_send_ready_for_query,
	.report_param_status = standard_report_param_status,
};

static const ProtocolInterface *second_protocol_handler = NULL;

const ProtocolInterface *
GetStandardProtocolHandler(void)
{
	return &standard_protocol_handler;
}

const ProtocolInterface *
GetSecondProtocolHandler(void)
{
	return second_protocol_handler;
}

void
SetSecondProtocolHandler(const ProtocolInterface *handler)
{
	second_protocol_handler = handler;
}

const ProtocolInterface *
GetProtocolHandlerByFd(pgsocket server_fd)
{
	for (int i = 0; i < lengthof(protocol_listeners); i++)
	{
		if (protocol_listeners[i].in_use &&
			protocol_listeners[i].server_fd == server_fd)
			return protocol_listeners[i].handler;
	}

	return GetStandardProtocolHandler();
}

void
RegisterProtocolHandlerForSocket(pgsocket server_fd,
								 const ProtocolInterface *handler)
{
	if (handler == NULL)
		handler = GetStandardProtocolHandler();

	for (int i = 0; i < lengthof(protocol_listeners); i++)
	{
		if (!protocol_listeners[i].in_use ||
			protocol_listeners[i].server_fd == server_fd)
		{
			protocol_listeners[i].in_use = true;
			protocol_listeners[i].server_fd = server_fd;
			protocol_listeners[i].handler = handler;
			return;
		}
	}

	ereport(LOG,
			(errmsg("could not register protocol handler for socket %d",
					(int) server_fd)));
}

static int
standard_accept(pgsocket server_fd, ClientSocket *client_sock)
{
	return AcceptConnection(server_fd, client_sock);
}

static Port *
standard_init(ClientSocket *client_sock)
{
	return pq_init(client_sock);
}

static void
standard_mainfunc(Port *port)
{
	PostgresMain(port->database_name, port->user_name);
}

static void
standard_send_cancel_key(int pid)
{
	StringInfoData buf;

	pq_beginmessage(&buf, PqMsg_BackendKeyData);
	pq_sendint32(&buf, (int32) pid);
	pq_sendbytes(&buf, MyCancelKey, MyCancelKeyLength);
	pq_endmessage(&buf);
}

static void
standard_end_command(const QueryCompletion *qc, CommandDest dest)
{
	EndCommand(qc, dest, false);
}

static void
standard_comm_reset(void)
{
	pq_comm_reset();
}

static bool
standard_is_reading_msg(void)
{
	return pq_is_reading_msg();
}

static void
standard_send_ready_for_query(CommandDest dest)
{
	ReadyForQuery(dest);
}

static void
standard_report_param_status(const char *name, char *val)
{
	StringInfoData msgbuf;

	pq_beginmessage(&msgbuf, PqMsg_ParameterStatus);
	pq_sendstring(&msgbuf, name);
	pq_sendstring(&msgbuf, val);
	pq_endmessage(&msgbuf);
}
