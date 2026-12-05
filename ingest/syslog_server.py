"""asyncio UDP + TCP syslog receiver (default 0.0.0.0:5514).

Frames -> parsers.parse_syslog -> Dispatcher.route -> in-memory batch, flushed
to SQLite every second by a single writer task. Unknown programs are counted
in status ("syslog" source, counter "unknown:<app>") and a few samples are kept.
Optional intel matching: every fw_event/dns_query is checked against the
indicator DB, and hits go to intel_hits.
"""
import asyncio
import ipaddress
import logging

from . import parsers

log = logging.getLogger("ingest.syslog")

MAX_LINE = 65536
LOCAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                 "fc00::/7", "fe80::/10")]


def _is_local(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(a in n for n in LOCAL_NETS)


class SyslogIngest:
    def __init__(self, store, status, host="0.0.0.0", port=5514, flush_interval=1.0,
                 intel_matcher=None, allowed_peers=None):
        self.store = store
        self.status = status
        self.host = host
        self.port = port
        self.flush_interval = flush_interval
        self.dispatch = parsers.Dispatcher()
        self.batch = {}
        self.intel = intel_matcher  # callable(table, row) or None
        self.allowed_peers = set(allowed_peers or [])  # empty = accept all
        self._udp = None
        self._tcp = None
        self._flusher = None
        self.bound_port = None

    # ---------- message handling ----------
    def handle_frame(self, data, peer=None):
        try:
            line = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
        except Exception:  # pragma: no cover
            return
        line = line.strip("\r\n\x00 ")
        if not line:
            return
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE]
        st = self.status
        st.bump("syslog", "received")
        st.seen("syslog")
        rec = parsers.parse_syslog(line)
        rec["peer"] = peer[0] if peer else None
        try:
            table, row, source = self.dispatch.route(rec)
        except Exception as e:
            st.error("syslog", "parser crash app=%s: %s" % (rec.get("app"), e))
            return
        if source == "unknown":
            app = rec.get("app") or "-"
            st.bump("syslog", "unknown")
            st.bump("unknown_programs", app[:40])
            if len(st.unknown_samples) < st.unknown_samples.maxlen:
                st.unknown_samples.append(line[:300])
            return
        if row is None:
            st.bump(source, "unparsed")
            if st.counter(source, "unparsed") <= 20:
                st.error(source, "unparsed: " + line[:300])
            return
        if "_skip" in row:
            st.bump(source, "skipped")
            return
        row["host"] = rec.get("host") or (peer[0] if peer else None)
        self.batch.setdefault(table, []).append(row)
        st.bump(source, "parsed")
        st.seen(source)  # receive time (feed health), not the device's event clock

    def flush(self):
        batch, self.batch = self.batch, {}
        if not batch:
            return 0
        try:
            n = self.store.write_batch(batch)
            self.status.bump("store", "rows", n)
        except Exception as e:
            self.status.error("store", "flush failed: %s" % e)
            return 0
        if self.intel:
            for table, rows in batch.items():
                for row in rows:
                    try:
                        self.intel(table, row)
                    except Exception as e:
                        self.status.error("intel", "match failed: %s" % e)
        return n

    async def _flush_loop(self):
        while True:
            await asyncio.sleep(self.flush_interval)
            self.flush()

    def _peer_ok(self, peer):
        return not self.allowed_peers or (peer and peer[0] in self.allowed_peers)

    # ---------- servers ----------
    async def start(self):
        loop = asyncio.get_running_loop()
        outer = self

        class UDP(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if not outer._peer_ok(addr):
                    outer.status.bump("syslog", "rejected_peer")
                    return
                # one datagram is normally one message; tolerate several LF-joined
                for part in data.split(b"\n"):
                    outer.handle_frame(part, addr)

            def error_received(self, exc):  # pragma: no cover
                outer.status.error("syslog", "udp: %s" % exc)

        self._udp, _ = await loop.create_datagram_endpoint(UDP, local_addr=(self.host, self.port))
        self.bound_port = self._udp.get_extra_info("sockname")[1]
        # TCP on the same port number (ephemeral: reuse UDP's number if free)
        try:
            self._tcp = await asyncio.start_server(self._tcp_client, self.host, self.bound_port)
        except OSError as e:
            self.status.error("syslog", "tcp bind %s:%s failed: %s" % (self.host, self.bound_port, e))
        self._flusher = asyncio.ensure_future(self._flush_loop())
        self.status.set_info("syslog_listen", "%s:%s udp+tcp" % (self.host, self.bound_port))
        log.info("syslog listening on %s:%s (udp+tcp)", self.host, self.bound_port)

    async def _tcp_client(self, reader, writer):
        peer = writer.get_extra_info("peername")
        if not self._peer_ok(peer):
            self.status.bump("syslog", "rejected_peer")
            writer.close()
            return
        self.status.bump("syslog", "tcp_connections")
        buf = b""
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                buf += chunk
                frames, buf = parsers.split_tcp_frames(buf)
                for fr in frames:
                    self.handle_frame(fr, peer)
                if len(buf) > 4 * MAX_LINE:  # runaway frame without delimiter
                    self.status.error("syslog", "tcp frame overflow from %s" % (peer,))
                    buf = b""
            if buf.strip():
                self.handle_frame(buf, peer)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def stop(self):
        if self._flusher:
            self._flusher.cancel()
        if self._udp:
            self._udp.close()
        if self._tcp:
            self._tcp.close()
            await self._tcp.wait_closed()
        self.flush()


def make_intel_matcher(store, status, intel_mod=None):
    """Returns a callable(table,row) that records intel hits for remote peers."""
    if intel_mod is None:
        from . import intel as intel_mod

    def match(table, row):
        if table in ("fw_events", "ids_alerts"):
            for a, b in ((row.get("src"), row.get("dst")), (row.get("dst"), row.get("src"))):
                if a and not _is_local(a):
                    for h in intel_mod.ip_intel(a):
                        store.add_intel_hit(a, h.get("kind"), h["feed"], h.get("detail"),
                                            local_ip=b if _is_local(b) else None, remote_ip=a,
                                            source=table, ts=row.get("ts"))
                        status.bump("intel", "hits")
        elif table == "dns_queries":
            for h in intel_mod.domain_intel(row.get("qname")):
                store.add_intel_hit(h.get("indicator") or row.get("qname"), h.get("kind"),
                                    h["feed"], h.get("detail"), local_ip=row.get("client_ip"),
                                    source=table, ts=row.get("ts"))
                status.bump("intel", "hits")
    return match
