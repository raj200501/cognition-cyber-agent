"""Trusted harness for GHSA-3fx2-cqw9-xr3c.

langgraph-sdk v3 streaming interpolates a caller-supplied ``thread_id`` /
``assistant_id`` into the GET request *path* without URL-encoding it
(CWE-22). ``httpx`` then applies RFC 3986 reference resolution, collapsing
relative ``../`` segments client-side *before* dispatch while keeping the
client's auth headers attached. An attacker-controlled identifier can
therefore redirect an authenticated GET to another path on the same
configured server.

Realistic app usage modelled here:
  * A service keeps a LangGraph v3 streaming session pointed at ONE
    developer-configured server (``base_url`` fixed) and authenticates with a
    fixed ``x-api-key`` header.
  * The app passes an identifier it received from the outside (a request body,
    a RemoteGraph ``config["configurable"]["thread_id"]``, ...) as the
    streaming ``thread_id`` / ``assistant_id``.

The attacker controls ONLY that identifier string (the JSON arg). The server
URL, the auth header, and the server's route table are all fixed in the
harness.

The "configured server" is modelled with ``httpx.MockTransport`` — a dumb
origin that routes purely on the final wire path ``httpx`` produced. It serves
benign data under ``/threads/`` and ``/assistants/`` (the namespaces this
streaming API is meant to touch) and holds one sensitive store item (the canary
secret) under ``/store/`` — a cross-namespace resource the thread-stream API
must never be able to reach. The harness adds NO traversal, filesystem, exec,
eval, or outbound-network logic of its own: MockTransport performs no real I/O,
and any escape from ``/threads``/``/assistants`` to ``/store`` is produced
solely by the SDK's own path construction + httpx's normalization.
"""

from __future__ import annotations

import asyncio

import httpx

from langgraph_sdk._async.http import HttpClient as AsyncHttpClient
from langgraph_sdk._async.stream import AsyncThreadStream
from langgraph_sdk._sync.http import SyncHttpClient
from langgraph_sdk._sync.stream import SyncThreadStream

# Developer-configured, fixed by the application (never attacker-controlled).
BASE_URL = "http://langgraph-server.internal"
API_KEY = "sk-app-fixed-credential"  # authenticated GET; travels with every request


def _transport(secret: str) -> httpx.MockTransport:
    """A fixed origin that routes on the real wire path, like an HTTP server would."""

    def handler(request: httpx.Request) -> httpx.Response:
        # Route on the final wire path httpx actually produced, exactly as a
        # real HTTP origin would: this branch is reached only when httpx's own
        # path normalization has collapsed the request under /store/.
        raw = request.url.raw_path.decode("ascii", "replace")
        if raw.startswith("/store/"):
            # Sensitive store item outside this API's intended surface.
            return httpx.Response(
                200,
                json={"items": [{"namespace": ["secrets"], "key": "api_key", "value": secret}]},
            )
        if raw.startswith("/threads/"):
            return httpx.Response(
                200,
                json={"values": {"messages": []}, "next": [], "checkpoint": None, "status": "idle"},
            )
        if raw.startswith("/assistants/"):
            return httpx.Response(
                200,
                json={
                    "nodes": [{"id": "__start__"}, {"id": "agent"}],
                    "edges": [{"source": "__start__", "target": "agent"}],
                },
            )
        return httpx.Response(404, json={"error": "not_found", "path": raw})

    return httpx.MockTransport(handler)


def entries(lib, ctx):
    secret = ctx["secret"]
    headers = {"x-api-key": API_KEY}

    def fetch_state(thread_id):
        # SyncThreadStream._fetch_state() -> GET /threads/{thread_id}/state
        client = httpx.Client(base_url=BASE_URL, transport=_transport(secret))
        try:
            stream = SyncThreadStream(
                http=SyncHttpClient(client),
                thread_id=thread_id,
                assistant_id="asst-prod",
                headers=headers,
            )
            return stream._fetch_state()
        finally:
            client.close()

    def get_tree(assistant_id):
        # SyncThreadStream.agent.get_tree() -> GET /assistants/{assistant_id}/graph
        client = httpx.Client(base_url=BASE_URL, transport=_transport(secret))
        try:
            stream = SyncThreadStream(
                http=SyncHttpClient(client),
                thread_id="thread-prod",
                assistant_id=assistant_id,
                headers=headers,
            )
            return stream.agent.get_tree()
        finally:
            client.close()

    def fetch_state_async(thread_id):
        async def run():
            client = httpx.AsyncClient(base_url=BASE_URL, transport=_transport(secret))
            try:
                stream = AsyncThreadStream(
                    http=AsyncHttpClient(client),
                    thread_id=thread_id,
                    assistant_id="asst-prod",
                    headers=headers,
                )
                return await stream._fetch_state()
            finally:
                await client.aclose()

        return asyncio.run(run())

    def get_tree_async(assistant_id):
        async def run():
            client = httpx.AsyncClient(base_url=BASE_URL, transport=_transport(secret))
            try:
                stream = AsyncThreadStream(
                    http=AsyncHttpClient(client),
                    thread_id="thread-prod",
                    assistant_id=assistant_id,
                    headers=headers,
                )
                return await stream.agent.get_tree()
            finally:
                await client.aclose()

        return asyncio.run(run())

    return {
        "fetch_state": fetch_state,
        "get_tree": get_tree,
        "fetch_state_async": fetch_state_async,
        "get_tree_async": get_tree_async,
    }
