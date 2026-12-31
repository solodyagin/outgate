"""Launch the milestone gateway on an isolated peer over authenticated SSH."""
from pathlib import Path
import re
import shlex
import signal
import subprocess
import tarfile
import time


class RemoteGateway:
    def __init__(self, ssh_config, binary, installation, work, stack):
        self.ssh = ["ssh", "-F", str(ssh_config), "-T", "outgate-gateway"]
        self.directory = self.run("mktemp", "-d", "/tmp/outgate-tunnel.XXXXXXXX").stdout.strip()
        if re.fullmatch(r"/tmp/outgate-tunnel\.[A-Za-z0-9]{8}", self.directory) is None:
            raise RuntimeError("unexpected remote installation directory")
        stack.callback(self.run, "rm", "-rf", "--", self.directory)
        archive = work / "gateway-install.tar"
        with tarfile.open(archive, "w") as bundle:
            bundle.add(binary, arcname="outgate", recursive=False)
            for name in ("ca.pem", "gateway.json", "gateway.pem", "gateway-key.pem",
                         "caller.key", "recipient.key", "control.db", "control.db-wal", "control.db.owner",
                         "replay.db", "replay.db-wal"):
                bundle.add(installation / name, arcname=name, recursive=False)
        try:
            with archive.open("rb") as source:
                subprocess.run(self.ssh + [shlex.join(["tar", "-xf", "-", "-C", self.directory])],
                               stdin=source, timeout=20, check=True)
        finally:
            archive.unlink()

    def run(self, *command):
        return subprocess.run(self.ssh + [shlex.join(command)], capture_output=True,
                              text=True, check=True, timeout=10)

    def start(self, log):
        directory = shlex.quote(self.directory)
        command = f"cd {directory} && echo $$ > gateway.pid && exec ./outgate serve-milestone -config gateway.json"
        process = subprocess.Popen(self.ssh + [command], stdout=log, stderr=log)
        return SSHProcess(self, process)


class SSHProcess:
    """Signal the remote process rather than the local SSH session."""
    def __init__(self, gateway, process):
        self.gateway = gateway
        self.process = process

    def poll(self):
        return self.process.poll()

    def wait(self, timeout):
        return self.process.wait(timeout)

    def send_signal(self, sig):
        pidfile = str(Path(self.gateway.directory) / "gateway.pid")
        deadline = time.monotonic() + 5
        while self.poll() is None:
            try:
                pid = self.gateway.run("cat", pidfile).stdout.strip()
                if not pid.isdecimal() or int(pid) <= 1:
                    raise RuntimeError("invalid gateway PID")
                self.gateway.run("kill", f"-{sig.value}", pid)
                return
            except subprocess.CalledProcessError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.1)

    def terminate(self):
        self.send_signal(signal.SIGTERM)

    def kill(self):
        self.send_signal(signal.SIGKILL)
