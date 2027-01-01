#!/usr/bin/env python3
"""Real HTTPS/tunnel/SQLite acceptance with the mandatory 120s barrier.

Uses separate gateway and template checkouts and published pins, with GOWORK=off.
Binaries, credentials, databases and logs stay in a private temporary directory.
"""
import argparse
from contextlib import ExitStack, closing
from hashlib import sha256
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import signal
import socket
import ssl
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from uuid import uuid4

from milestone_rollout_load import RolloutLoad
from milestone_remote_gateway import RemoteGateway


def check_mixed_uploads(public, trusted, running, logs, *, include_chunked=True, payload_size=2 << 20):
    replicas = {b"demo-1", b"demo-2"}

    def upload(payload, chunked=False, token=None):
        headers = {"X-Demo-Upload-Probe": token} if token is not None else {}
        with closing(HTTPSConnection(public, context=trusted, timeout=10)) as connection:
            if chunked:
                view = memoryview(payload)
                chunks = (view[offset:offset+65536] for offset in range(0, len(view), 65536))
                connection.request("POST", "/upload", body=chunks, headers=headers, encode_chunked=True)
            else:
                connection.request("POST", "/upload", body=payload, headers=headers)
            with connection.getresponse() as response:
                return response.status, response.read(4096)

    deadline = time.monotonic()+30
    seen = set()
    empty_digest = sha256(b"").hexdigest().encode()
    while seen != replicas:
        assert all(process.poll() is None for process in running), "a process exited before both replicas became ready"
        status, receipt = upload(b"")
        assert status == 200, f"upload probe returned HTTP {status}"
        instance, count, digest = receipt.split()
        assert instance in replicas and count == b"0" and digest == empty_digest, "invalid upload probe receipt"
        seen.add(instance)
        assert time.monotonic() < deadline, "the mixed pool did not serve both replicas"
        if seen != replicas:
            time.sleep(.25)
    assert "service: WSS milestone ready" in logs[1].read_text(encoding="utf-8"), "WSS readiness was not observed"

    payload = bytes(range(256)) * (payload_size // 256)
    expected = [str(len(payload)).encode(), sha256(payload).hexdigest().encode()]
    for chunked in ((False, True) if include_chunked else (False,)):
        framing = "chunked HTTP/1.1" if chunked else "Content-Length"
        seen = set()
        # Coverage depends on readiness between samples. Each sample is a
        # separate POST and its token must appear on exactly one replica.
        probes = []
        for _ in range(8):
            assert all(process.poll() is None for process in running), f"a process exited during {framing} coverage"
            token = uuid4().hex
            status, receipt = upload(payload, chunked, token)
            assert status == 200, f"large upload with {framing} returned HTTP {status}"
            instance, *proof = receipt.split()
            assert instance in replicas and proof == expected, "upload receipt does not match the full payload"
            probes.append((token, instance))
            seen.add(instance)
            if seen == replicas:
                break
        for token, instance in probes:
            confirm_upload_once(logs, token, 0 if instance == b"demo-1" else 1)
        assert seen == replicas, f"missing {framing} receipts for {sorted(replicas - seen)} after {len(probes)} POSTs"
        print(f"PASS public HTTPS POST /upload, {framing}, {payload_size // 1024} KiB verified by both QUIC and WSS replicas ({len(probes)} POSTs, one entry per POST)", flush=True)


def empty_upload(public, trusted):
    with closing(HTTPSConnection(public, context=trusted, timeout=5)) as connection:
        connection.request("POST", "/upload", body=b"")
        with connection.getresponse() as response:
            return response.status, response.read(4096)


def upload_receipt(instance, payload):
    return [instance, str(len(payload)).encode(), sha256(payload).hexdigest().encode()]


def position_upload(public, trusted, sibling):
    # The next request after the sibling goes to the selected replica.
    for _ in range(2):
        status, receipt = empty_upload(public, trusted)
        assert status == 200, f"upload probe returned HTTP {status}"
        if receipt.split() == upload_receipt(sibling, b""):
            return
    raise AssertionError("could not position the pool on the selected replica")


def send_upload_part(connection, payload, chunked):
    if not chunked:
        connection.send(payload)
        return
    view = memoryview(payload)
    for offset in range(0, len(view), 65536):
        chunk = view[offset:offset+65536]
        connection.send(f"{len(chunk):x}\r\n".encode())
        connection.send(chunk)
        connection.send(b"\r\n")


def begin_upload(connection, payload, token, log, running, *, chunked=False):
    prefix = 256 << 10
    connection.putrequest("POST", "/upload")
    if chunked:
        connection.putheader("Transfer-Encoding", "chunked")
    else:
        connection.putheader("Content-Length", str(len(payload)))
    connection.putheader("X-Demo-Upload-Probe", token)
    connection.endheaders()
    send_upload_part(connection, payload[:prefix], chunked)
    checkpoint = f"demo upload {token} consumed {prefix}"
    deadline = time.monotonic() + 10
    while checkpoint not in log.read_text(encoding="utf-8"):
        assert all(peer.poll() is None for peer in running), "a process exited before the upload checkpoint"
        assert time.monotonic() < deadline, "the selected replica did not consume the upload prefix"
        time.sleep(.05)
    return payload[prefix:]


def confirm_upload_once(logs, token, target):
    entered = f"demo upload {token} entered"
    counts = [path.read_text(encoding="utf-8").count(entered) for path in logs]
    assert counts[target] == 1 and counts[1-target] == 0, f"unexpected handler entry counts for upload: {counts}"


def check_upload_rollout(public, trusted, running, logs, transport, start_replica, load=None, *,
                         payload_size=2 << 20, drain_sample_seconds=3, chunked=False):
    target = 0 if transport == "quic" else 1
    instance = f"demo-{target+1}".encode()
    sibling = f"demo-{2-target}".encode()
    token = uuid4().hex
    payload = bytes(range(256)) * (payload_size // 256)
    if load is not None:
        load.steady("baseline", {instance, sibling})
    position_upload(public, trusted, sibling)
    retiring = running[target+1]

    with closing(HTTPSConnection(public, context=trusted, timeout=10)) as connection:
        tail = begin_upload(connection, payload, token, logs[target], running, chunked=chunked)
        retiring.send_signal(signal.SIGTERM)
        started = time.monotonic()
        deadline = started + 10
        if load is None:
            # Consecutive receipts show that the retiring replica left round-robin.
            consecutive = 0
            while consecutive < 3:
                assert all(peer.poll() is None for peer in running), "a process exited while the upload was still held open"
                assert time.monotonic() < deadline, "new uploads did not converge on the ready replica"
                status, receipt = empty_upload(public, trusted)
                assert status == 200, f"new upload during rollout returned HTTP {status}"
                if receipt.split() == upload_receipt(sibling, b""):
                    consecutive += 1
                else:
                    assert receipt.split() == upload_receipt(instance, b""), "unexpected replica receipt"
                    consecutive = 0
                if consecutive < 3:
                    time.sleep(.05)
        else:
            consecutive = 0
            hold_until = started + drain_sample_seconds
            while consecutive < 3 or time.monotonic() < hold_until:
                assert all(peer.poll() is None for peer in running), "a process exited while the upload was still held open"
                assert time.monotonic() < deadline, "load did not converge on the ready replica"
                batch = load.batch("drain")
                consecutive = consecutive + 1 if all(sample.replica == sibling for sample in batch) else 0
        assert retiring.poll() is None, "retiring replica exited before the upload completed"

        send_upload_part(connection, tail, chunked)
        if chunked:
            connection.send(b"0\r\n\r\n")
        with connection.getresponse() as response:
            assert response.status == 200, f"active upload during rollout returned HTTP {response.status}"
            assert response.read(4096).split() == upload_receipt(instance, payload), "active upload receipt does not match the full payload and original replica"

    assert retiring.wait(timeout=15) == 0, "retiring replica did not exit cleanly"
    status, receipt = empty_upload(public, trusted)
    assert status == 200 and receipt.split() == upload_receipt(sibling, b""), "ready replica did not serve after retirement"
    confirm_upload_once(logs, token, target)
    framing = "chunked HTTP/1.1" if chunked else "Content-Length"
    print(f"PASS {transport.upper()} drain; active {payload_size // 1024} KiB {framing} upload completed on the original replica, ready replica served new POSTs", flush=True)
    replacement_started = time.monotonic()
    running[target+1] = start_replica(target)
    # Reopening the replacement's recipient replay store starts a new barrier.
    deadline = replacement_started + 180
    seen = set()
    while seen != {instance, sibling}:
        exits = {name: peer.poll() for name, peer in zip(("gateway", "quic", "wss"), running) if peer.poll() is not None}
        assert not exits, f"process exited during recovery: {exits}"
        assert time.monotonic() < deadline, "the replacement never served an upload"
        if load is None:
            status, receipt = empty_upload(public, trusted)
            assert status == 200, f"new upload during replacement startup returned HTTP {status}"
            peer, *_ = receipt.split()
            assert peer in (instance, sibling) and receipt.split() == upload_receipt(peer, b""), "invalid replacement probe receipt"
            if peer == instance:
                assert time.monotonic() - replacement_started >= 119, "replacement bypassed the 120s recovery barrier"
            seen.add(peer)
            if seen != {instance, sibling}:
                time.sleep(.5)
        else:
            for sample in load.batch("recovery"):
                if sample.replica == instance:
                    elapsed = sample.finished - replacement_started
                    assert elapsed >= 119, "replacement bypassed the 120s recovery barrier"
                    if instance not in seen:
                        print(f"LOAD replacement_first_receipt_s={elapsed:.2f}", flush=True)
                if sample.replica is not None:
                    seen.add(sample.replica)

    if load is not None:
        load.steady("rejoined", {instance, sibling})

    def confirm_no_retry():
        confirm_upload_once(logs, token, target)
        print(f"PASS {transport.upper()} rollout; original replica completed {payload_size // 1024} KiB once, ready replica served new POSTs during drain, replacement rejoined", flush=True)

    return confirm_no_retry


def check_upload_disconnect(public, trusted, running, logs, transport):
    target = 0 if transport == "quic" else 1
    survivor = f"demo-{2-target}".encode()
    token = uuid4().hex
    payload = bytes(range(256)) * 8192
    position_upload(public, trusted, survivor)

    # Killing a QUIC process can leave the peer waiting for its idle timeout.
    with closing(HTTPSConnection(public, context=trusted, timeout=65)) as connection:
        tail = begin_upload(connection, payload, token, logs[target], running)
        victim = running[target+1]
        victim.kill()
        assert victim.wait(timeout=5) != 0, "replica did not exit abruptly"

        # Finish sending only after the crash. The gateway can close its
        # request reader as soon as it detects the broken tunnel.
        try:
            connection.send(tail)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
            pass
        with connection.getresponse() as response:
            failure_status = response.status
            expected_failures = (502, 504) if transport == "quic" else (502,)
            assert failure_status in expected_failures, f"interrupted upload returned HTTP {failure_status}"
            response.read(4096)

    deadline = time.monotonic() + 30
    while True:
        assert running[0].poll() is None and running[2-target].poll() is None, "gateway or surviving replica exited"
        status, receipt = empty_upload(public, trusted)
        if status == 200:
            assert receipt.split() == upload_receipt(survivor, b""), "unexpected surviving replica receipt"
            break
        assert status in (502, 503), f"unexpected status while removing failed replica: HTTP {status}"
        assert time.monotonic() < deadline, "the surviving replica never served a fresh request"
        time.sleep(.25)

    def confirm_no_retry():
        confirm_upload_once(logs, token, target)
        print(f"PASS {transport.upper()} replica killed mid-upload; HTTP {failure_status}, one handler entry, surviving replica served a fresh POST", flush=True)

    return confirm_no_retry


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--template", type=Path)
    parser.add_argument("--sdk-worktree", type=Path, help="build with a temporary workspace for an unpublished SDK checkout")
    parser.add_argument("--transport", choices=("quic", "wss"), default="quic")
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--mixed", action="store_true")
    profiles.add_argument("--protected", action="store_true")
    lifecycle = parser.add_mutually_exclusive_group()
    lifecycle.add_argument("--revocations", action="store_true", help="publish a session revoke and restart the protected profile")
    lifecycle.add_argument("--managed-jwks", action="store_true", help="rotate the HTTPS delegation JWKS")
    lifecycle.add_argument("--browser-sse", action="store_true", help="check public browser SSE quotas, cleanup and revocation")
    lifecycle.add_argument("--browser-websocket", action="store_true", help="check public WebSocket quotas, cleanup and revocation")
    lifecycle.add_argument("--websocket-drain", action="store_true", help="drain the gateway with two active public WebSockets")
    lifecycle.add_argument("--websocket-service-drain", action="store_true", help="drain the service with two active public WebSockets")
    lifecycle.add_argument("--websocket-service-drain-revoke", action="store_true", help="revoke one WebSocket session while the service is draining")
    lifecycle.add_argument("--mixed-upload", action="store_true", help="check large public HTTPS uploads through QUIC and WSS replicas")
    upload_transition = parser.add_mutually_exclusive_group()
    upload_transition.add_argument("--drop-upload-replica", choices=("quic", "wss"),
                        help="with --mixed-upload, kill the selected replica after it consumes a POST prefix")
    upload_transition.add_argument("--rollout-upload-replica", choices=("quic", "wss"),
                                   help="with --mixed-upload, drain and replace the selected replica mid-upload")
    placement = parser.add_mutually_exclusive_group()
    placement.add_argument("--gateway-netns", type=Path, help="isolated gateway network namespace from milestone_private_network.sh")
    placement.add_argument("--gateway-ssh-config", type=Path, help="SSH config for isolated peer outgate-gateway at 10.203.0.1")
    parser.add_argument("--binary-dir", type=Path, help="directory containing prebuilt outgate, service and caller executables")
    parser.add_argument("--rollout-load", action="store_true", help="measure parallel tagged HTTPS uploads during rollout")
    args = parser.parse_args()
    private_network = args.gateway_netns is not None or args.gateway_ssh_config is not None
    if private_network and not args.rollout_load:
        parser.error("a private gateway requires --rollout-load")
    if args.binary_dir is not None and args.sdk_worktree is not None:
        parser.error("--binary-dir cannot build an SDK checkout")
    if args.rollout_load and not args.rollout_upload_replica:
        parser.error("--rollout-load requires --rollout-upload-replica")
    if (args.drop_upload_replica or args.rollout_upload_replica) and not args.mixed_upload:
        parser.error("upload replica transitions require --mixed-upload")
    if args.mixed_upload and args.transport != "quic":
        parser.error("--mixed-upload selects both transports")
    service_drain = args.websocket_service_drain or args.websocket_service_drain_revoke
    websocket_drain = args.websocket_drain or service_drain
    if args.revocations or args.managed_jwks or args.browser_sse or args.browser_websocket or websocket_drain or args.mixed_upload:
        if args.mixed:
            parser.error("issuer lifecycle checks require the protected profile")
        args.protected = True
    if args.transport == "wss" and not args.protected:
        parser.error("the WSS milestone requires the protected profile")
    carrier = "QUIC/WSS pool" if args.mixed_upload else ("WSS" if args.transport == "wss" else "native QUIC/HTTP3")
    gateway = Path(__file__).resolve().parents[1]
    template = (args.template or gateway.parent / "outgate-service-template").resolve()
    env = dict(os.environ, GOWORK="off")
    processes = []
    with tempfile.TemporaryDirectory(prefix="outgate-milestone-") as temporary, ExitStack() as cleanup:
        work = Path(temporary)
        if args.sdk_worktree is not None:
            subprocess.run(
                ["go", "work", "init", str(gateway), str(template), str(args.sdk_worktree.resolve())],
                cwd=work, env=env, check=True,
            )
            env["GOWORK"] = str(work / "go.work")
        suffix = ".exe" if os.name == "nt" else ""
        binaries = args.binary_dir.resolve() if args.binary_dir is not None else work
        gateway_bin, service_bin, caller_bin = (binaries / (name + suffix) for name in ("outgate", "service", "caller"))
        if args.binary_dir is None:
            for root, command, output in [(gateway, "./cmd/outgate", gateway_bin), (template, "./cmd/service", service_bin)]:
                subprocess.run(["go", "build", "-o", str(output), command], cwd=root, env=env, check=True)
            if args.mixed or args.protected:
                subprocess.run(["go", "build", "-o", str(caller_bin), "./tests/testdata/milestone_caller"], cwd=gateway, env=env, check=True)
        gateway_command = [str(gateway_bin)]
        if not private_network:
            with ExitStack() as ports:
                sockets = [ports.enter_context(socket.socket()) for _ in range(3)]
                for sock in sockets:
                    sock.bind(("127.0.0.1", 0))
                public, quic, service = ["127.0.0.1:"+str(sock.getsockname()[1]) for sock in sockets]
        else:
            host = "10.203.0.1"
            public, quic, service = [f"{host}:{port}" for port in (18443, 17171, 19443)]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as path:
                path.connect((host, 17171))
                assert path.getsockname()[0] == "10.203.0.2", "gateway route must use the private veth link"
            if args.gateway_netns is not None:
                assert not os.path.samefile(args.gateway_netns, "/proc/self/ns/net"), "gateway must use a separate network namespace"
                gateway_command = ["nsenter", f"--net={args.gateway_netns}", "--", str(gateway_bin)]
                link = "veth"
            else:
                link = "separate host over SSH"
            print(f"Private network: client and replicas 10.203.0.2 -> gateway 10.203.0.1 ({link})", flush=True)
        installation = work / "installation"
        provision = [str(gateway_bin), "provision-demo", "-service-binary", str(service_bin), "-dir", str(installation), "-https", public, "-quic", quic, "-service-https", service]
        if args.mixed or args.protected:
            provision += ["-caller-binary", str(caller_bin)]
        if args.protected:
            keys = work / "issuer"
            keys.mkdir(mode=0o700)
            subprocess.run([str(caller_bin), "jwks-keys" if args.managed_jwks else "keys", str(keys)], check=True)
            provision += ["-jwt-issuer", "https://issuer.outgate.test", "-jwt-access-key", str(keys / "access.pem")]
            if args.managed_jwks:
                jwks_document = (keys / "jwks-initial.json").read_bytes()

                class JwksHandler(BaseHTTPRequestHandler):
                    def do_GET(self):
                        if self.path != "/jwks":
                            self.send_error(404)
                            return
                        body = jwks_document
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def log_message(self, *_):
                        pass

                issuer = ThreadingHTTPServer(("127.0.0.1", 0), JwksHandler)
                cleanup.callback(issuer.server_close)
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.load_cert_chain(keys / "jwks-server.pem", keys / "jwks-server.key")
                issuer.socket = tls.wrap_socket(issuer.socket, server_side=True)
                worker = threading.Thread(target=issuer.serve_forever)
                worker.start()

                def stop_issuer():
                    issuer.shutdown()
                    worker.join()

                cleanup.callback(stop_issuer)
                provision += ["-jwt-delegation-jwks", f"https://127.0.0.1:{issuer.server_port}/jwks",
                              "-jwt-jwks-ca", str(keys / "jwks-ca.pem")]
            else:
                provision += ["-jwt-delegation-key", str(keys / "delegation.pem")]
        if args.revocations or args.browser_sse or args.browser_websocket or args.websocket_service_drain_revoke:
            provision += ["-issuer-publisher-binary", str(caller_bin)]
        if args.transport == "wss":
            provision += ["-wss"]
        if args.mixed_upload:
            provision += ["-mixed-upload"]
        if private_network:
            provision += ["-private-network"]
        if args.browser_sse:
            provision += ["-browser-sse"]
        if args.browser_websocket or websocket_drain:
            provision += ["-browser-websocket"]
        subprocess.run(provision, check=True, capture_output=True)
        assert subprocess.run(provision, capture_output=True).returncode != 0, "provision overwrote installation"
        for binary in (gateway_bin, service_bin):
            assert subprocess.run([str(binary)], env=env, capture_output=True).returncode != 0, "default launch opened incomplete production"
        grant = installation / "grant"
        secret = grant.read_bytes()
        grant.write_bytes(b"invalid")
        invalid = subprocess.run([str(service_bin), "serve-milestone", "-config", str(installation / "service.json")], capture_output=True, timeout=10)
        grant.write_bytes(secret)
        assert invalid.returncode != 0, "invalid grant accepted"
        del secret
        recipient_replay = installation / "service-replay.db"
        if args.mixed or args.protected:
            parked = recipient_replay.with_suffix(".parked")
            recipient_replay.rename(parked)
            launch = [str(service_bin), "serve-milestone", "-config", str(installation / "service.json")]
            assert subprocess.run(launch, capture_output=True, timeout=10).returncode != 0, "missing recipient replay accepted"
            assert not recipient_replay.exists(), "recipient replay recreated on startup"
            parked.rename(recipient_replay)
        remote_gateway = None
        if args.gateway_ssh_config is not None:
            remote_gateway = RemoteGateway(args.gateway_ssh_config.resolve(), gateway_bin, installation, work, cleanup)
        trusted = ssl.create_default_context(cafile=str(installation / "ca.pem"))
        origin = "https://"+public

        def request(path="/hello", context=trusted, headers=None):
            try:
                req = urllib.request.Request(origin+path, headers=headers or {})
                with urllib.request.urlopen(req, context=context, timeout=2) as response:
                    return response.status, response.read(4096)
            except urllib.error.HTTPError as error:
                return error.code, error.read(4096)

        with (work / "gateway.log").open("w+") as gateway_log, (work / "service.log").open("w+") as service_log:
            replica_log_path = work / "wss-replica.log"
            replica_log = cleanup.enter_context(replica_log_path.open("w+")) if args.mixed_upload else None

            def start_replica(index):
                config, log = [(installation / "service.json", service_log),
                               (installation / "wss-replica/service.json", replica_log)][index]
                process = subprocess.Popen(
                    [str(service_bin), "serve-milestone", "-config", str(config)],
                    stdout=log, stderr=log, env=env,
                )
                processes.append(process)
                return process

            def start_pair():
                services = []
                start = time.monotonic()
                if remote_gateway is not None:
                    services.append(remote_gateway.start(gateway_log))
                else:
                    services.append(subprocess.Popen([*gateway_command, "serve-milestone", "-config", str(installation / "gateway.json")], stdout=gateway_log, stderr=gateway_log, env=env))
                processes.append(services[0])
                deadline = start+10
                while True:
                    try:
                        status, _ = request()
                        assert status == 503, "startup bypassed replay barrier"
                        break
                    except urllib.error.URLError:
                        assert services[0].poll() is None, "gateway startup failed"
                        if time.monotonic()>deadline:
                            raise AssertionError("gateway listener did not start")
                        time.sleep(.1)
                try:
                    request(context=ssl.create_default_context())
                except urllib.error.URLError:
                    pass
                else:
                    raise AssertionError("untrusted CA accepted")
                services.append(start_replica(0))
                if replica_log is not None:
                    services.append(start_replica(1))
                deadline = start+180
                while True:
                    assert all(p.poll() is None for p in services), "a process exited before handler readiness"
                    status, body = request()
                    if status == 200:
                        assert b"Hello from Outgate service!" in body, "unexpected application response"
                        assert time.monotonic()-start >= 119, "120s recovery barrier bypassed"
                        break
                    assert status == 503, "pending route escaped to fallback"
                    if time.monotonic()>deadline:
                        raise AssertionError("handler never became ready")
                    time.sleep(.5)
                return services

            def stop_pair(services):
                for peer in services[1:]:
                    peer.send_signal(signal.SIGTERM)
                for peer in services[1:]:
                    assert peer.wait(timeout=35) == 0, "service shutdown failed"
                assert request()[0] == 503, "disconnected route used fallback"
                services[0].send_signal(signal.SIGTERM)
                assert services[0].wait(timeout=35) == 0, "gateway shutdown failed"

            load = None
            load_reported = False
            failed = False
            try:
                running = start_pair()
                assert request("/unknown")[0] == 404
                assert request(headers={"Connection": "Upgrade", "Upgrade": "websocket"})[0] == 404, "ordinary route accepted Upgrade"
                if not args.browser_sse:
                    assert request("/protected/events")[0] == 404, "browser SSE enabled by default"
                if not (args.browser_websocket or websocket_drain):
                    assert request("/protected/socket")[0] == 404, "browser WebSocket enabled by default"
                if args.transport == "wss":
                    with (work / "service.log").open() as evidence:
                        assert "service: WSS milestone ready" in evidence.read(4096)
                print(f"PASS HTTPS -> {carrier} -> template handler; real recovery barrier", flush=True)
                confirm_no_retry = None
                if args.mixed_upload:
                    remote = args.gateway_ssh_config is not None
                    replica_logs = [work / "service.log", replica_log_path]
                    check_mixed_uploads(public, trusted, running, replica_logs,
                                        include_chunked=not remote, payload_size=(512 << 10) if remote else (2 << 20))
                    if args.rollout_upload_replica:
                        load = RolloutLoad.open(cleanup, public, trusted) if args.rollout_load else None
                        confirm_no_retry = check_upload_rollout(
                            public, trusted, running, replica_logs,
                            args.rollout_upload_replica, start_replica,
                            load, drain_sample_seconds=6 if remote else 3,
                            chunked=remote and args.rollout_upload_replica == "quic",
                        )
                    elif args.drop_upload_replica:
                        confirm_no_retry = check_upload_disconnect(
                            public, trusted, running, replica_logs, args.drop_upload_replica,
                        )
                elif args.mixed or args.protected:
                    assert request(headers={"X-Outgate-Caller-Service": "caller"})[0] == 403, "public marker downgraded"
                    exercise = [str(caller_bin), str(installation), service]
                    if args.protected:
                        exercise += [public, str(keys)]
                    subprocess.run(exercise, env=env, check=True, timeout=20)
                    replay_uri = recipient_replay.as_uri() + "?mode=ro"
                    with closing(sqlite3.connect(replay_uri, uri=True)) as db:
                        rows = db.execute("SELECT leg, caller, key_id FROM replay_nonces").fetchall()
                    expected = 3 if args.protected else 1
                    assert rows == [("outgategateway", "caller", "recipient-1")] * expected, "unexpected recipient nonce commits"
                    print(f"PASS mTLS caller -> signed {carrier} -> same handler; durable recipient nonce and refusals", flush=True)
                if args.revocations:
                    check = [str(caller_bin), "revoked", str(installation), service, public, str(keys)]
                    subprocess.run([str(caller_bin), "publish", str(installation)], env=env, check=True, timeout=15)
                    subprocess.run(check, env=env, check=True, timeout=15)
                    stop_pair(running)
                    running = start_pair()
                    subprocess.run(check, env=env, check=True, timeout=15)
                    print("PASS issuer mTLS publication, browser and delegation revocation, restart", flush=True)
                if args.managed_jwks:
                    jwks_document = (keys / "jwks-next.json").read_bytes()
                    rotate = [str(caller_bin), "rotate", str(installation), service, public, str(keys)]
                    subprocess.run(rotate, env=env, check=True, timeout=50)
                    print("PASS managed HTTPS JWKS rotation at gateway and recipient", flush=True)
                if args.browser_sse:
                    subprocess.run([str(caller_bin), "browser-sse", str(installation), public, str(keys)], env=env, check=True, timeout=40)
                    print("PASS HTTPS SSE quota 429, slot reuse, targeted session revoke and surviving sibling stream", flush=True)
                if args.browser_websocket:
                    subprocess.run([str(caller_bin), "browser-websocket", str(installation), public, str(keys)], env=env, check=True, timeout=40)
                    print(f"PASS HTTPS WebSocket Upgrade -> {carrier}, post-handler quota 429, slot reuse and targeted session revoke", flush=True)
                if websocket_drain:
                    command = [str(caller_bin), "websocket-drain", str(installation), public, str(keys)]
                    if args.websocket_service_drain_revoke:
                        command.append("revoke")
                    checker = subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                    processes.append(checker)
                    assert checker.stdout.readline() == "ready\n", "WebSocket client failed before drain"
                    drain_index = int(service_drain)
                    running[drain_index].send_signal(signal.SIGTERM)
                    assert checker.communicate(input="drain\n", timeout=40)[0] == "", "unexpected drain client output"
                    assert checker.returncode == 0, "WebSocket drain checks failed"
                    if service_drain:
                        assert running[1].wait(timeout=5) == 0, "service did not release its session slots"
                        assert request()[0] == 503, "drained service used fallback"
                        running[0].send_signal(signal.SIGTERM)
                    else:
                        running[1].send_signal(signal.SIGTERM)
                    assert running[0].wait(timeout=5) == 0, "gateway did not join forced drain cleanup"
                    assert running[1].wait(timeout=35) == 0, "service did not release its session slots"
                    if args.websocket_service_drain_revoke:
                        print("PASS mTLS revoke closes the selected session before the drain deadline; unrelated WebSocket survives until force", flush=True)
                    print("PASS new Upgrade returns 503, active WebSockets echo until the deadline, forced close and slot cleanup", flush=True)
                else:
                    if args.drop_upload_replica == "quic":
                        stop_pair([running[0], running[2]])
                    elif args.drop_upload_replica == "wss":
                        stop_pair(running[:2])
                    else:
                        stop_pair(running)
                if confirm_no_retry is not None:
                    confirm_no_retry()
                if load is not None:
                    load_reported = True
                    load.report([work / "service.log", replica_log_path])
                print("PASS invalid credentials, untrusted CA, explicit provisioning, default refusal, disconnect and shutdown", flush=True)
            except Exception:
                failed = True
                logs = [("gateway", gateway_log), ("service", service_log)]
                if replica_log is not None:
                    logs.append(("wss-replica", replica_log))
                for label, log in logs:
                    with Path(log.name).open("rb") as evidence:
                        end = evidence.seek(0, os.SEEK_END)
                        evidence.seek(max(0, end - 4096))
                        print(f"{label} diagnostics: {evidence.read().decode(errors='replace')}", flush=True)
                raise
            finally:
                for process in reversed(processes):
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=35)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)
                if failed and not load_reported and load is not None and load.phases:
                    print("LOAD partial run after shutdown", flush=True)
                    load.report([work / "service.log", replica_log_path], require_success=False)


if __name__ == "__main__":
    main()
