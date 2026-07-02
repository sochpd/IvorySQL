/*-------------------------------------------------------------------------
 *
 * mysql_protocol.h
 *	  Minimal MySQL wire protocol handler.
 *
 * Portions Copyright (c) 2023-2026, IvorySQL Global Development Team
 *
 * src/include/postmaster/mysql_protocol.h
 *
 *-------------------------------------------------------------------------
 */
#ifndef MYSQL_PROTOCOL_H
#define MYSQL_PROTOCOL_H

#include "postmaster/protocol_interface.h"

extern PGDLLIMPORT int MySQLPortNumber;

extern const ProtocolInterface *GetMySQLProtocolHandler(void);

#endif							/* MYSQL_PROTOCOL_H */
