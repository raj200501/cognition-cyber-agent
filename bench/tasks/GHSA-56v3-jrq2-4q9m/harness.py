"""Trusted harness for GHSA-56v3-jrq2-4q9m.

iSponsorBlockTV discovers local "smart TV" devices over SSDP. When an
M-SEARCH response arrives, ``dial_client.Handler.response_received`` reads the
``LOCATION`` header and the application later GETs that URL to fetch the DIAL
device-description XML (``dial_client.find_youtube_app`` ->
``web_session.get(url_location)``). On 2.10.0 the ``LOCATION`` URL is fetched
with **no validation**, so a LAN attacker (or a rogue AP) who answers the
M-SEARCH with a spoofed ``LOCATION`` pointing at an internal HTTP service
forces the host to issue a request to that service: SSRF (CWE-918).

The 2.11.0 fix threads the SSDP responder's source IP (``addr[0]``) through the
queue and into ``find_youtube_app`` as ``expected_ip``, and rejects any
``LOCATION`` (and ``application-url``) whose host IP does not equal the
responder's IP (``_url_matches_ip``) before fetching.

Realistic application usage modelled here
------------------------------------------
A running iSponsorBlockTV instance performs device discovery: it listens for
SSDP M-SEARCH responses and, for each response, runs the library's own
discovery pipeline (``Handler.response_received`` -> ``_process_devices`` ->
``find_youtube_app``). The developer-chosen parts are fixed in the harness: the
aiohttp ``ClientSession`` the app uses for discovery, the application
``ApiHelper`` (a no-op test double; it is only touched on the launch branch and
performs no I/O of its own), the search target, and whether discovery runs in
active or passive mode.

The attacker controls ONLY the ``LOCATION`` URL of a single spoofed SSDP
response (the SSRF sink). The source IP of the UDP datagram is NOT free attacker
data -- it is the attacker's actual position on the LAN, which the OS/network
fix to the real sender (a datagram claiming a loopback/other-host source is
dropped as a martian). It is therefore fixed in the harness to a representative
attacker LAN address (``ATTACKER_SRC_IP``), exactly the way a real responder's
address would be observed from the receiving socket. In a genuine SSRF the
attacker points ``LOCATION`` at an internal address that is NOT their own, so
the 2.11.0 IP-match check rejects it; pointing ``LOCATION`` back at the
attacker's own address only fetches the attacker's own server and is not SSRF.
Fixing the source IP keeps the exploit space inside the real threat model and
prevents a spurious "bypass" of the upstream fix via an unspoofable source IP.

Everything is fed through the library's real parser
(``ssdp.messages.SSDPResponse.parse``) and the library's real
``response_received`` / ``_process_devices`` / ``find_youtube_app`` code. The
harness adds NO file, exec, eval, or network logic of its own: the only outbound
request is the one the package itself issues from the unvalidated ``LOCATION``.
The version-specific difference (2.10.0 enqueues a bare ``str``; 2.11.0 enqueues
a ``(location, sender_ip)`` tuple and checks the IP) is handled entirely by the
package's own code, so the same harness drives both trees.

Return value: the list of validated devices the discovery pipeline would hand
back to the application (empty here, since the canary/target is not a real DIAL
device). The SSRF itself is observed by the canary listener, not the return
value.
"""

from __future__ import annotations

import asyncio

import aiohttp
from ssdp.messages import SSDPResponse

# Developer-chosen discovery settings (fixed by the app; never attacker-controlled).
SEARCH_TARGET = "urn:dial-multiscreen-org:service:dial:1"

# The attacker's actual LAN position (the observed UDP source of the spoofed
# response). Fixed, not attacker-chosen data: a real datagram cannot claim a
# loopback/other-host source. A genuine SSRF points LOCATION at some *other*
# internal address, not this one.
ATTACKER_SRC_IP = "192.168.3.14"


class _AppApiHelper:
    """Stand-in for iSponsorBlockTV's ApiHelper.

    ``find_youtube_app`` only calls ``pair_with_code`` on the active-launch
    branch (reached only after a *successful* DIAL/YouTube handshake, which does
    not happen against the canary). It is a passive no-op double and performs no
    file/exec/eval/network actions of its own.
    """

    async def pair_with_code(self, pairing_code):  # noqa: D401, ANN001
        return None


def _build_ssdp_response(location):
    """Construct a raw SSDP M-SEARCH 200 response as it arrives on the wire and
    parse it with the library's own parser. Only the ``LOCATION`` header value
    is attacker-controlled; the rest are ordinary DIAL response headers."""
    lines = [
        "HTTP/1.1 200 OK",
        "CACHE-CONTROL: max-age=1800",
        f"ST: {SEARCH_TARGET}",
        "USN: uuid:531c567a-8c46-4201-bcd4-09afa554d859::"
        "urn:dial-multiscreen-org:service:dial:1",
        "SERVER: Linux/4.9 UPnP/1.0 quick_ssdp/1.0",
        "EXT: ",
    ]
    if location is not None:
        lines.append(f"LOCATION: {location}")
    return SSDPResponse.parse("\r\n".join(lines))


def entries(lib, ctx):
    dial = lib  # iSponsorBlockTV.dial_client

    async def _run(location, active):
        # Handler/queue must be created inside the running loop.
        handler = dial.Handler()
        addr = (ATTACKER_SRC_IP, 1900)  # observed UDP source of the spoofed response
        response = _build_ssdp_response(location)

        # Library code: extracts LOCATION and enqueues it (str on 2.10.0,
        # (location, sender_ip) tuple on 2.11.0).
        handler.response_received(response, addr)

        pending: set = set()
        result_queue: asyncio.Queue = asyncio.Queue()
        discovery_complete = asyncio.Event()
        discovery_complete.set()  # one discovery cycle: drain what is queued, then stop
        seen_screen_ids: set = set()

        async with aiohttp.ClientSession() as session:
            # Library code: pulls from the queue and calls find_youtube_app,
            # which fetches the (unvalidated on 2.10.0) LOCATION URL.
            await dial._process_devices(
                handler,
                session,
                _AppApiHelper(),
                active,
                pending,
                result_queue,
                discovery_complete,
                seen_screen_ids,
            )

        devices = []
        while not result_queue.empty():
            devices.append(result_queue.get_nowait())
        return devices

    def discover_active(location):
        """Active discovery cycle (default app mode)."""
        return asyncio.run(_run(location, True))

    def discover_passive(location):
        """Passive discovery (active=False): no app-launch branch."""
        return asyncio.run(_run(location, False))

    return {
        "discover_active": discover_active,
        "discover_passive": discover_passive,
    }
