#!/usr/bin/env python3
"""Real loopback HTTPS/QUIC/SQLite acceptance with the mandatory 120s barrier.

Uses separate gateway and template checkouts and published pins, with GOWORK=off.
Binaries, credentials, databases and logs stay in a private temporary directory.
"""
import argparse
from contextlib import closing
import os
from pathlib import Path
import signal
import socket
import ssl
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--template", type=Path)
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--mixed", action="store_true")
    profiles.add_argument("--protected", action="store_true")
    args = parser.parse_args()
    gateway = Path(__file__).resolve().parents[1]
    template = (args.template or gateway.parent / "outgate-service-template").resolve()
    env = dict(os.environ, GOWORK="off")
    processes = []
    with tempfile.TemporaryDirectory(prefix="outgate-milestone-") as temporary:
        work = Path(temporary)
        suffix = ".exe" if os.name == "nt" else ""
        gateway_bin, service_bin = work / ("outgate"+suffix), work / ("service"+suffix)
        for root, command, output in [(gateway, "./cmd/outgate", gateway_bin), (template, "./cmd/service", service_bin)]:
            subprocess.run(["go", "build", "-o", str(output), command], cwd=root, env=env, check=True)
        if args.mixed or args.protected:
            caller_bin = work / ("caller"+suffix)
            subprocess.run(["go", "build", "-o", str(caller_bin), "./tests/testdata/milestone_caller"], cwd=gateway, env=env, check=True)
        sockets = [socket.socket() for _ in range(3)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        public, quic, service = ["127.0.0.1:"+str(sock.getsockname()[1]) for sock in sockets]
        for sock in sockets:
            sock.close()
        installation = work / "installation"
        provision = [str(gateway_bin), "provision-demo", "-service-binary", str(service_bin), "-dir", str(installation), "-https", public, "-quic", quic, "-service-https", service]
        if args.mixed or args.protected:
            provision += ["-caller-binary", str(caller_bin)]
        if args.protected:
            keys = work / "issuer"
            keys.mkdir(mode=0o700)
            subprocess.run([str(caller_bin), "keys", str(keys)], check=True)
            provision += ["-jwt-issuer", "https://issuer.outgate.test", "-jwt-access-key", str(keys / "access.pem"),
                          "-jwt-delegation-key", str(keys / "delegation.pem")]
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
            try:
                start = time.monotonic()
                processes.append(subprocess.Popen([str(gateway_bin), "serve-milestone", "-config", str(installation / "gateway.json")], stdout=gateway_log, stderr=gateway_log, env=env))
                deadline = start+10
                while True:
                    try:
                        status, _ = request()
                        assert status == 503, "startup bypassed replay barrier"
                        break
                    except urllib.error.URLError:
                        assert processes[0].poll() is None, "gateway startup failed"
                        if time.monotonic()>deadline:
                            raise AssertionError("gateway listener did not start")
                        time.sleep(.1)
                try:
                    request(context=ssl.create_default_context())
                except urllib.error.URLError:
                    pass
                else:
                    raise AssertionError("untrusted CA accepted")
                processes.append(subprocess.Popen([str(service_bin), "serve-milestone", "-config", str(installation / "service.json")], stdout=service_log, stderr=service_log, env=env))
                deadline = start+180
                while True:
                    assert all(p.poll() is None for p in processes), "a process exited before handler readiness"
                    status, body = request()
                    if status == 200:
                        assert b"Hello from Outgate service!" in body, "unexpected application response"
                        assert time.monotonic()-start >= 119, "120s recovery barrier bypassed"
                        break
                    assert status == 503, "pending route escaped to fallback"
                    if time.monotonic()>deadline:
                        raise AssertionError("handler never became ready")
                    time.sleep(.5)
                assert request("/unknown")[0] == 404
                print("PASS HTTPS -> native QUIC/HTTP3 -> template handler; real recovery barrier", flush=True)
                if args.mixed or args.protected:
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
                    print("PASS mTLS caller -> signed QUIC/HTTP3 -> same handler; durable recipient nonce and refusals", flush=True)
                processes[1].send_signal(signal.SIGTERM)
                assert processes[1].wait(timeout=35) == 0, "service shutdown failed"
                assert request()[0] == 503, "disconnected route used fallback"
                processes[0].send_signal(signal.SIGTERM)
                assert processes[0].wait(timeout=35) == 0, "gateway shutdown failed"
                print("PASS invalid credentials, untrusted CA, explicit provisioning, default refusal, disconnect and shutdown", flush=True)
            except Exception:
                for label, log in [("gateway", gateway_log), ("service", service_log)]:
                    log.seek(0)
                    print(f"{label} diagnostics: {log.read(4096)}", flush=True)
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


if __name__ == "__main__":
    main()
