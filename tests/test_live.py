"""The live view reports counts and masked paths only, and never writes."""
import urllib.error
import urllib.request

from aiready.live import Feed, make_handler, mask_path, run_mock_scan


def test_mask_path_hides_ids_and_query():
    url = "https://graph.microsoft.com/v1.0/sites/3f2a9c1e-1111-2222-3333-444455556666/drives?$top=5&x=secret"
    assert mask_path(url) == "/v1.0/sites/{id}/drives"


def test_scan_events_have_no_row_content_and_only_get():
    feed = Feed()
    run_mock_scan(feed, delay=0)
    calls = [e for e in feed.history if e["kind"] == "call"]
    assert calls and all(e["method"] == "GET" for e in calls)
    assert all(set(e) == {"kind", "t", "n", "method", "path", "status", "rows"} for e in calls)
    assert feed.history[0]["kind"] == "start" and feed.history[-1]["kind"] == "done"
    assert feed.history[-1]["calls"] == len(calls)


def test_server_is_view_only():
    from http.server import ThreadingHTTPServer
    import threading
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(Feed()))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        assert b"Live scan view" in urllib.request.urlopen(base + "/").read()
        req = urllib.request.Request(base + "/", data=b"x", method="POST")
        try:
            urllib.request.urlopen(req)
            assert False, "POST should be refused"
        except urllib.error.HTTPError as e:
            assert e.code == 405
    finally:
        server.shutdown()
