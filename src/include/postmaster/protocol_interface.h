/*-------------------------------------------------------------------------
 *
 * protocol_interface.h
 *	  Backend wire protocol dispatch hooks.
 *
 * Portions Copyright (c) 1996-2026, PostgreSQL Global Development Group
 * Portions Copyright (c) 2023-2026, IvorySQL Global Development Team
 *
 * src/include/postmaster/protocol_interface.h
 *
 *-------------------------------------------------------------------------
 */
#ifndef PROTOCOL_INTERFACE_H
#define PROTOCOL_INTERFACE_H

#include "lib/stringinfo.h"
#include "tcop/dest.h"

typedef struct ClientSocket ClientSocket;
typedef struct Port Port;

typedef enum ProtocolKind
{
	PROTOCOL_KIND_POSTGRES,
	PROTOCOL_KIND_EXTERNAL,
} ProtocolKind;

typedef int (*ProtocolAcceptHook) (pgsocket server_fd,
								   ClientSocket *client_sock);
typedef Port *(*ProtocolInitHook) (ClientSocket *client_sock);
typedef int (*ProtocolStartupHook) (Port *port);
typedef void (*ProtocolMainHook) (Port *port);
typedef int (*ProtocolReadCommandHook) (StringInfo inBuf);
typedef void (*ProtocolEndCommandHook) (const QueryCompletion *qc,
										CommandDest dest);
typedef void (*ProtocolSendCancelKeyHook) (int pid);
typedef void (*ProtocolCommResetHook) (void);
typedef bool (*ProtocolIsReadingMsgHook) (void);
typedef void (*ProtocolSendReadyForQueryHook) (CommandDest dest);
typedef void (*ProtocolReportParamStatusHook) (const char *name, char *val);

typedef struct ProtocolInterface
{
	ProtocolKind kind;
	const char *name;

	ProtocolAcceptHook accept;
	ProtocolInitHook init;
	ProtocolStartupHook startup;
	ProtocolMainHook mainfunc;

	ProtocolReadCommandHook read_command;
	ProtocolEndCommandHook end_command;
	ProtocolSendCancelKeyHook send_cancel_key;
	ProtocolCommResetHook comm_reset;
	ProtocolIsReadingMsgHook is_reading_msg;
	ProtocolSendReadyForQueryHook send_ready_for_query;
	ProtocolReportParamStatusHook report_param_status;
} ProtocolInterface;

extern const ProtocolInterface *GetStandardProtocolHandler(void);
extern const ProtocolInterface *GetSecondProtocolHandler(void);
extern void SetSecondProtocolHandler(const ProtocolInterface *handler);

extern const ProtocolInterface *GetProtocolHandlerByFd(pgsocket server_fd);
extern void RegisterProtocolHandlerForSocket(pgsocket server_fd,
											 const ProtocolInterface *handler);

#endif							/* PROTOCOL_INTERFACE_H */
