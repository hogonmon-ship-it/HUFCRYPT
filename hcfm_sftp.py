import os
import stat
import posixpath

try:
    import paramiko
    PARAMIKO_OK = True
    PARAMIKO_ERR = None
except ImportError as _e:
    paramiko = None
    PARAMIKO_OK = False
    PARAMIKO_ERR = _e


def _require_paramiko():
    if not PARAMIKO_OK:
        raise ImportError("paramiko is required for SSH/SFTP. Install with: pip install paramiko") from PARAMIKO_ERR


class RemoteSession:
    """Manages an SSH + SFTP connection for HCFM CLI and TUI."""

    def __init__(self, host, username, port=22, password=None, key_filename=None, timeout=10):
        self.host = host
        self.username = username
        self.port = int(port)
        self.password = password
        self.key_filename = key_filename or None
        self.timeout = timeout
        self.ssh = None
        self.sftp = None
        self.cwd = "."
        self.connected = False

    @property
    def label(self):
        return f"{self.username}@{self.host}:{self.port}"

    def connect(self, initial_dir=None):
        _require_paramiko()
        ssh = paramiko.SSHClient()
        # Load system and user known_hosts so changed host keys (MITM) are rejected;
        # only brand-new hosts are accepted via TOFU (AutoAddPolicy).
        try:
            ssh.load_system_host_keys()
        except Exception:
            pass
        known_hosts = os.path.expanduser("~/.ssh/known_hosts")
        if os.path.isfile(known_hosts):
            try:
                ssh.load_host_keys(known_hosts)
            except Exception:
                pass
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs = {
            "hostname": self.host,
            "port": self.port,
            "username": self.username,
            "timeout": self.timeout,
            "allow_agent": True,
            "look_for_keys": True,
        }
        if self.password:
            kwargs["password"] = self.password
        if self.key_filename:
            kwargs["key_filename"] = os.path.expanduser(self.key_filename)

        ssh.connect(**kwargs)
        sftp = ssh.open_sftp()
        self.ssh = ssh
        self.sftp = sftp
        self.connected = True
        if initial_dir:
            self.cwd = self.normalize(initial_dir)
        else:
            try:
                self.cwd = sftp.normalize(".")
            except Exception:
                self.cwd = "/"
        return self

    def close(self):
        self.connected = False
        if self.sftp is not None:
            try:
                self.sftp.close()
            except Exception:
                pass
            self.sftp = None
        if self.ssh is not None:
            try:
                self.ssh.close()
            except Exception:
                pass
            self.ssh = None

    def normalize(self, path):
        if not path:
            return self.cwd
        if path.startswith("/"):
            return posixpath.normpath(path)
        return posixpath.normpath(posixpath.join(self.cwd, path))

    def listdir_attr(self, path=None):
        if not self.connected or self.sftp is None:
            raise RuntimeError("Not connected to SFTP")
        target = self.normalize(path) if path else self.cwd
        attrs = self.sftp.listdir_attr(target)
        dirs = []
        files = []
        for a in attrs:
            is_dir = stat.S_ISDIR(a.st_mode)
            entry = {
                "name": a.filename,
                "path": posixpath.join(target, a.filename),
                "is_dir": is_dir,
                "size": a.st_size or 0,
                "mode": a.st_mode or 0,
                "mtime": a.st_mtime or 0,
            }
            if is_dir:
                dirs.append(entry)
            else:
                files.append(entry)
        dirs.sort(key=lambda e: e["name"].lower())
        files.sort(key=lambda e: e["name"].lower())
        return dirs + files

    def is_dir(self, remote_path):
        st = self.sftp.lstat(self.normalize(remote_path))
        return stat.S_ISDIR(st.st_mode)

    def is_symlink(self, remote_path):
        st = self.sftp.lstat(self.normalize(remote_path))
        return stat.S_ISLNK(st.st_mode)

    def mkdir(self, remote_path):
        target = self.normalize(remote_path)
        self.sftp.mkdir(target)
        return target

    def remove(self, remote_path):
        target = self.normalize(remote_path)
        st = self.sftp.lstat(target)
        if stat.S_ISLNK(st.st_mode):
            self.sftp.remove(target)
            return
        if stat.S_ISDIR(st.st_mode):
            for item in self.listdir_attr(target):
                if item["name"] in (".", "..") or "/" in item["name"] or "\\" in item["name"]:
                    continue
                self.remove(item["path"])
            self.sftp.rmdir(target)
        else:
            self.sftp.remove(target)

    def rename(self, old_path, new_path):
        self.sftp.rename(self.normalize(old_path), self.normalize(new_path))

    def read_bytes(self, remote_path, max_bytes=None):
        target = self.normalize(remote_path)
        with self.sftp.open(target, "rb") as f:
            return f.read(max_bytes) if max_bytes is not None else f.read()

    def write_bytes(self, remote_path, data):
        target = self.normalize(remote_path)
        with self.sftp.open(target, "wb") as f:
            f.write(data)

    def upload(self, local_path, remote_dir, progress_cb=None):
        """Upload a local file or directory recursively into remote_dir."""
        local_abs = os.path.abspath(local_path)
        remote_dir = self.normalize(remote_dir)
        base = os.path.basename(local_abs.rstrip(os.sep))
        dst = posixpath.join(remote_dir, base)

        if os.path.isdir(local_abs):
            try:
                self.sftp.mkdir(dst)
            except IOError:
                pass
            for root, dirs, files in os.walk(local_abs):
                rel = os.path.relpath(root, local_abs)
                r_root = dst if rel == "." else posixpath.join(dst, rel.replace(os.sep, "/"))
                for d in dirs:
                    try:
                        self.sftp.mkdir(posixpath.join(r_root, d))
                    except IOError:
                        pass
                for fn in files:
                    l_file = os.path.join(root, fn)
                    r_file = posixpath.join(r_root, fn)
                    self.sftp.put(l_file, r_file, callback=progress_cb)
            return dst
        else:
            self.sftp.put(local_abs, dst, callback=progress_cb)
            return dst

    def download(self, remote_path, local_dir, progress_cb=None):
        """Download a remote file or directory recursively into local_dir safely (no traversal, no symlink following)."""
        remote_abs = self.normalize(remote_path)
        local_dir_abs = os.path.abspath(local_dir)
        os.makedirs(local_dir_abs, exist_ok=True)
        base = posixpath.basename(remote_abs.rstrip("/")) or "remote_item"
        if base in (".", "..") or "/" in base or "\\" in base or "\x00" in base:
            raise ValueError(f"Unsafe remote filename: {base!r}")
        dst = os.path.abspath(os.path.join(local_dir_abs, base))
        if os.path.commonpath([local_dir_abs, dst]) != local_dir_abs:
            raise ValueError(f"Path traversal blocked for remote entry: {base!r}")

        st = self.sftp.lstat(remote_abs)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing to download remote symlink: {remote_abs}")

        if stat.S_ISDIR(st.st_mode):
            os.makedirs(dst, exist_ok=True)
            for item in self.listdir_attr(remote_abs):
                name = item["name"]
                if name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
                    raise ValueError(f"Unsafe remote filename in listing: {name!r}")
                if stat.S_ISLNK(item.get("mode", 0)):
                    continue
                self.download(item["path"], dst, progress_cb=progress_cb)
            return dst
        else:
            self.sftp.get(remote_abs, dst, callback=progress_cb)
            return dst

    def exec_command(self, command, timeout=30):
        if not self.connected or self.ssh is None:
            raise RuntimeError("Not connected to SSH")
        _, stdout, stderr = self.ssh.exec_command(command, timeout=timeout)
        rc = stdout.channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        return rc, out, err


def parse_remote_spec(spec):
    """Parse '[user@]host[:port]:/path' or '[user@]host[:port]' into components."""
    user = os.environ.get("USER") or "root"
    port = 22
    path = None

    if ":" in spec:
        left, right = spec.split(":", 1)
        # Check if right starts with port digits before another ':'
        if ":" in right:
            maybe_port, maybe_path = right.split(":", 1)
            if maybe_port.isdigit():
                port = int(maybe_port)
                path = maybe_path or None
                host_part = left
            else:
                host_part = left
                path = right or None
        elif right.isdigit():
            host_part = left
            port = int(right)
        else:
            host_part = left
            path = right or None
    else:
        host_part = spec

    if "@" in host_part:
        user, host = host_part.split("@", 1)
    else:
        host = host_part

    if not host:
        raise ValueError(f"Invalid remote host specification: {spec}")
    return user, host, port, path
