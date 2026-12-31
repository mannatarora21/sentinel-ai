import json

import httpx

from backend.sensor import forward


def test_eve_filter():
    sent = []

    def receive(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200)

    sample = dict(
        event_type="alert",
        src_ip="192.0.2.88",
        dest_ip="192.0.2.9",
        alert={"signature": "Unexpected DNS volume", "severity": 1},
        flow={"bytes_toserver": 4096},
    )
    with httpx.Client(
        transport=httpx.MockTransport(receive), base_url="http://localhost"
    ) as client:
        assert forward(["{", '{"event_type":"dns"}', json.dumps(sample)], client) == (
            1,
            1,
        )
    assert sent == [
        dict(
            origin="192.0.2.88",
            asset="192.0.2.9",
            title="Unexpected DNS volume",
            priority=5,
            attempts=1,
            outbound_kb=4,
        )
    ]
