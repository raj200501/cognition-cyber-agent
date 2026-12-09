"""Trusted harness for GHSA-2hjf-7455-w946 (aMQTT broker topic-filter ReDoS).

aMQTT is an MQTT broker. Two cooperating defects let a single client freeze the
whole broker with one SUBSCRIBE packet followed by one PUBLISH packet:

1. ``Broker.add_subscription()`` validates the placement of the single-level
   wildcard ``+`` with substring checks for ``"/+"`` / ``"+/"`` instead of
   verifying that every ``/``-delimited level that contains ``+`` is exactly
   ``+``. A malformed filter such as ``"+/" + "+" * 40`` is therefore *accepted*
   (return code != 0x80) and stored in ``self._subscriptions`` instead of being
   rejected per MQTT-4.7.1-3.
2. ``Broker._matches()`` turns every ``+`` of a stored filter into the greedy
   regex fragment ``[^/]*`` and evaluates ``re.compile(...).fullmatch(topic)``.
   A filter with many adjacent ``+`` becomes many adjacent ``[^/]*`` groups,
   which backtrack catastrophically against a published topic that partially
   matches but ultimately fails to match (e.g. a trailing ``/`` the greedy
   groups cannot consume).

Topic matching runs synchronously inside the broker's broadcast loop
(``_run_broadcast`` -> ``_matches`` for every stored filter), so the blow-up
blocks the asyncio event loop and denies service to every other client.

Realistic application usage modelled here
------------------------------------------
The "application" is an aMQTT broker started with its shipped default
configuration: anonymous access is allowed and NO topic-filtering plugin is
installed (installing one is the advisory's recommended *workaround*, i.e. it is
absent by default). The attacker is one connected MQTT client; it controls ONLY
the data of the packets it sends:

  * the SUBSCRIBE topic filter, and
  * the PUBLISH topic.

Everything else -- the broker, its configuration, its auth/topic-filter plugin
set, the subscription registry, and the matching code -- is fixed library code.

The harness drives the real, unmodified package code paths:
  * ``Broker.add_subscription((filter, qos), session)`` performs the real
    SUBSCRIBE validation + registration (defect #1), and
  * ``Broker._matches(topic, filter)`` for every registered filter reproduces
    exactly the two lines of ``Broker._run_broadcast`` that decide which
    subscribers a PUBLISH is delivered to (defect #2).

The harness adds NO regex, filesystem, exec, eval, or network logic of its own;
the only CPU work that can block is inside the package's ``_matches``.
"""

from __future__ import annotations

import asyncio

from amqtt.broker import Broker
from amqtt.session import Session

# Developer-fixed broker configuration (never attacker-controlled): the shipped
# aMQTT default -- anonymous auth allowed, and no topic-filtering plugin. This is
# the configuration under which the advisory says an anonymous client can
# exploit the broker without credentials.
BROKER_CONFIG = {
    "listeners": {"default": {"type": "tcp", "bind": "127.0.0.1:1883"}},
    "plugins": {
        "amqtt.plugins.authentication.AnonymousAuthPlugin": {"allow_anonymous": True},
    },
}

_SUBSCRIBE_QOS = 0


def _new_broker() -> Broker:
    # Constructed inside a running event loop (asyncio.run below); Broker.__init__
    # and its PluginManager both resolve the loop via asyncio.get_running_loop().
    # No listener is ever started -- only the in-memory subscribe/match code runs.
    return Broker(config=BROKER_CONFIG)


def _new_session(client_id: str = "attacker-client") -> Session:
    session = Session()
    session.client_id = client_id
    return session


def entries(lib, ctx):

    def subscribe_publish(sub_filter, pub_topic):
        """Full broker path: one client SUBSCRIBEs ``sub_filter`` then PUBLISHes
        ``pub_topic``. Returns the broker's decisions (subscribe return code,
        which filters ended up registered, whether the publish matched a
        subscription) -- deterministic and identical across versions for
        well-formed input. Both attacker-controlled strings are the only args.
        """

        async def go():
            broker = _new_broker()
            session = _new_session()
            # Real SUBSCRIBE handling: validates placement of +/# (defect #1) and,
            # if accepted, stores the filter in broker._subscriptions.
            rc = await broker.add_subscription((sub_filter, _SUBSCRIBE_QOS), session)
            # Real PUBLISH broadcast decision: _run_broadcast() iterates every
            # stored filter and calls _matches(published_topic, filter) (defect #2).
            matched = False
            for k_filter in list(broker._subscriptions.keys()):
                if broker._matches(pub_topic, k_filter):
                    matched = True
            return {
                "subscribe_rc": int(rc),
                "accepted": rc != 0x80,
                "registered_filters": sorted(broker._subscriptions.keys()),
                "delivered": matched,
            }

        return asyncio.run(go())

    def broadcast_match(stored_filter, pub_topic):
        """Sibling path: a PUBLISH is matched against a filter that is ALREADY in
        the subscription registry (e.g. restored from a persistent-session store,
        the "another code path" the advisory warns malformed filters can reach).
        Mirrors the single ``_matches`` call the broadcast loop makes per stored
        filter. Returns the match decision.
        """

        async def go():
            broker = _new_broker()
            return {"delivered": bool(broker._matches(pub_topic, stored_filter))}

        return asyncio.run(go())

    return {
        "subscribe_publish": subscribe_publish,
        "broadcast_match": broadcast_match,
    }
