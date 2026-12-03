"""Silent connection gate: a client whose IP is not on the app's allowed list is disconnected
the instant it connects - no page, no error, no HTTP response of any kind.

Used by run.bat / the updater through:  uvicorn app:app --http gate:GatedProtocol
"""
import sys

try:
    from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol as _Base
except Exception:                                    # httptools not installed
    from uvicorn.protocols.http.h11_impl import H11Protocol as _Base


class GatedProtocol(_Base):
    def connection_made(self, transport):
        peer = transport.get_extra_info("peername")
        host = peer[0] if peer else ""
        app = sys.modules.get("app")
        try:
            ok = bool(app) and app.ip_allowed(host)
        except Exception:
            ok = False                               # fail closed
        if not ok:
            try:
                app.note_denied(host)
            except Exception:
                pass
            transport.abort()                        # drop the connection, say nothing
            return
        super().connection_made(transport)
