#!/usr/bin/env python3

"""
Module that performs extraction. For usage, refer to documentation for the class
'Extractor'. This module can also be executed directly,
e.g. 'extractor.py <input> <output>'.
"""

import argparse
import contextlib
import errno
import hashlib
import multiprocessing
import os
import shutil
import signal
import stat
import sys
import tarfile
import tempfile
import traceback

import magic
import binwalk


def binwalk_args():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise PermissionError("Run the extractor as an unprivileged user.")
    return ["--preserve-symlinks", "-e", "-r"]


# The worker (--image-id) extracts into a tmpfs limited to FIRMAE_EXTRACT_TMP_MIB
# (default 1024 MiB, 256 inodes per MiB, at most 262144). A write that hits the
# limit can leave a truncated file while space is freed again soon after (-r
# removes the carved input; tools delete temporary files), so "zero blocks
# left" misses a full workspace. Below 1 % of its blocks or inodes, and at
# least 1 MiB / 64 inodes on small quotas, it counts as full; that minimum is
# at most 10 % of the filesystem, so an empty 1 MiB quota is not already full.
# On the default workspace that is about 10 MiB / 2621 inodes: a firmware that leaves less
# has used over 99 % of the quota and needs a larger one anyway.
FULL_PERCENT = 1
FULL_MIN_BYTES = 1 << 20
FULL_MIN_INODES = 64
FULL_MIN_MAX_PERCENT = 10       # cap of the two minimums on tiny quotas
QUOTA_ERRNOS = (errno.ENOSPC, errno.EDQUOT)
QUOTA_TEXTS = tuple(os.strerror(code) for code in QUOTA_ERRNOS)
QUOTA_HINT = ("the extraction workspace is full (no space or inodes left); raise "
              "FIRMAE_EXTRACT_TMP_MIB (MiB, default 1024, at most 4096) and run again")


class WorkspaceFull(OSError):
    """Extraction ran out of space or inodes; its output must not be published."""


def workspace_full(path):
    """True when the filesystem of `path` is out of, or nearly out of, blocks or inodes."""
    st = os.statvfs(path)
    unit = st.f_frsize or st.f_bsize or 1

    def short(total, free, minimum):
        minimum = min(minimum, total * FULL_MIN_MAX_PERCENT // 100)
        return bool(total) and free < max(total * FULL_PERCENT // 100, minimum)

    return (short(st.f_blocks, st.f_bavail, -(-FULL_MIN_BYTES // unit))
            or short(st.f_files, st.f_favail, FULL_MIN_INODES))


def is_quota_error(exc):
    """ENOSPC / EDQUOT, also wrapped in another exception: binwalk re-raises an
    OSError as a plain Exception (the OSError is its __context__), and an error
    crossing a process boundary keeps only its message."""
    todo, seen = [exc], set()
    while todo:
        exc = todo.pop()
        if exc is None or id(exc) in seen:
            continue
        seen.add(id(exc))
        if isinstance(exc, OSError) and exc.errno in QUOTA_ERRNOS:
            return True
        if any(text in str(exc) for text in QUOTA_TEXTS):
            return True
        todo += [exc.__cause__, exc.__context__]
    return False


@contextlib.contextmanager
def checked_extractors(check):
    """Call check() after each extraction utility binwalk runs: there a write
    that hit the quota still shows, before binwalk deletes the carved input."""
    try:
        from binwalk.modules.extractor import Extractor as utilities
    except ImportError:
        utilities = None
    run = getattr(utilities, "execute", None)
    if check is None or run is None:
        yield
        return

    def execute(self, *args, **kwargs):
        result = run(self, *args, **kwargs)
        check()
        return result
    utilities.execute = execute
    try:
        yield
    finally:
        utilities.execute = run


def restrict_worker_connections():
    """Apply to this process and its helpers before opening the firmware."""
    import platform
    import seccomp
    policy = seccomp.SyscallFilter(defaction=seccomp.ALLOW)
    if platform.machine() == "x86_64":
        policy.add_arch(seccomp.Arch.X86)  # the bundled unstuff helper is 32-bit
    for syscall in ("socket", "connect", "io_uring_setup"):
        policy.add_rule(seccomp.ERRNO(errno.EPERM), syscall)
    policy.load()


def _landlock():
    """syscall(name, *args) for landlock_<name>(2), which glibc does not wrap."""
    import ctypes
    import seccomp

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long

    def syscall(name, *args):
        number = seccomp.resolve_syscall(seccomp.Arch.NATIVE, "landlock_" + name)
        if number < 0:
            raise OSError(errno.ENOSYS, "libseccomp cannot resolve landlock_" + name)
        result = libc.syscall(number, *args)
        if result < 0:
            error = ctypes.get_errno()
            raise OSError(error, "landlock_%s: %s" % (name, os.strerror(error)))
        return result
    return syscall


def landlock_abi():
    """Landlock ABI version of the running kernel; OSError when Landlock is off."""
    return _landlock()("create_ruleset", None, 0, 1)     # LANDLOCK_CREATE_RULESET_VERSION


def restrict_worker_writes(workspace):
    """Allow filesystem writes only on the private workspace and /dev/null.

    Linux Landlock ABI 3 covers both writing and truncation. setpriv already
    set no_new_privs. All subsequently spawned extraction tools inherit this.
    """
    import struct

    syscall = _landlock()
    if landlock_abi() < 3:
        raise RuntimeError("extraction requires Landlock ABI 3 or newer")
    # linux/landlock.h: WRITE_FILE (1), REMOVE_DIR through REFER (4..13),
    # and TRUNCATE (14). Reads and execution keep their normal Unix checks.
    file_write = (1 << 1) | (1 << 14)
    mutations = file_write | sum(1 << bit for bit in range(4, 14))
    attr = struct.pack("=Q", mutations)
    rules = syscall("create_ruleset", attr, len(attr), 0)
    try:
        for path, rights in ((workspace, mutations), (os.devnull, file_write)):
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                syscall("add_rule", rules, 1, struct.pack("=Qi", rights, fd), 0)
            finally:
                os.close(fd)
        syscall("restrict_self", rules, 0)
    finally:
        os.close(rules)


def archive_rootfs(base_name, root_dir):
    """images/<tag>.tar.gz from the extracted root filesystem.

    As root: shutil.make_archive, unchanged. Not as root, entries the owner
    cannot read (mode 000 files, directories without r-x) would make the archive
    fail; they are given the owner's read (and search) bit for the time of the
    archiving only, and the tarball records the original mode. Everything else
    is what make_archive writes: the same member names ("." and "./<path>"),
    order, types, hard links and gzip stream."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return shutil.make_archive(base_name, "gztar", root_dir=root_dir)
    modes = _make_readable(root_dir)

    def restore(tarinfo):
        mode = modes.get(tarinfo.name)
        if mode is not None:
            tarinfo.mode = mode
        return tarinfo
    archive = base_name + ".tar.gz"
    with tarfile.open(archive, "w|gz") as tar:
        tar.add(root_dir, arcname=".", filter=restore)
    return archive


def _make_readable(root_dir):
    """Give the owner r (files) / r-x (directories) where missing; returns
    {arcname: original mode} of what was changed. Symlinks are never followed
    or changed. Iterative: firmware trees can be deep."""
    modes = {}
    stack = [(root_dir, ".")]
    while stack:
        path, arc = stack.pop()
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            continue
        isdir = stat.S_ISDIR(st.st_mode)
        need = stat.S_IRUSR | (stat.S_IXUSR if isdir else 0)
        if not (isdir or stat.S_ISREG(st.st_mode)):
            continue
        if st.st_mode & need != need:
            try:
                os.chmod(path, stat.S_IMODE(st.st_mode) | need)
                modes[arc] = stat.S_IMODE(st.st_mode)
            except OSError:
                pass
        if isdir:
            try:
                names = os.listdir(path)
            except OSError:
                continue
            for name in names:
                stack.append((os.path.join(path, name), os.path.join(arc, name)))
    return modes


class Extractor(object):
    """
    Class that extracts kernels and filesystems from firmware images, given an
    input file or directory and output directory.
    """

    # Directories that define the root of a UNIX filesystem, and the
    # appropriate threshold condition
    UNIX_DIRS = ["bin", "etc", "dev", "home", "lib", "mnt", "opt", "root",
                 "run", "sbin", "tmp", "usr", "var"]
    UNIX_THRESHOLD = 4

    # Lock to prevent concurrent access to visited set. Unfortunately, must be
    # static because it cannot be pickled or passed as instance attribute.
    visited_lock = multiprocessing.Lock()

    def __init__(self, indir, outdir=None, rootfs=True, kernel=True,
                 numproc=True, server=None, brand=None, debug=False, done=None):
        # Output file names (e.g. "12.tar.gz") that count as already extracted
        # although they are not in output_dir: the final images/ directory when
        # the extractor writes into a staging directory (--done-list).
        self.done = frozenset(done or ())

        # Input firmware update file or directory
        self._input = os.path.abspath(indir)
        # Output firmware directory
        self.output_dir = os.path.abspath(outdir) if outdir else None

        # Whether to attempt to extract kernel
        self.do_kernel = kernel
        self.kernel_done = False

        # Whether to attempt to extract root filesystem
        self.do_rootfs = rootfs
        self.rootfs_done = False

        # Brand of the firmware
        self.brand = brand
        self.image_id = None
        self.version_file = None
        # Set once the workspace ran full: nothing may be published afterwards.
        self.out_of_space = False

        # Hostname of SQL server
        self.database = server

        self.debug = debug

        self.parallel = numproc
        self.visited = {}

    @staticmethod
    def io_dd(indir, offset, size, outdir):
        """
        Given a path to a target file, extract size bytes from specified offset
        to given output file.
        """
        if not size:
            return

        with open(indir, "rb") as ifp:
            with open(outdir, "wb") as ofp:
                ifp.seek(offset, 0)
                while size > 0:
                    block = ifp.read(min(size, 1024 * 1024))
                    if not block:
                        raise EOFError("firmware section ended before its declared length")
                    ofp.write(block)
                    size -= len(block)

    @staticmethod
    def magic(indata, mime=False):
        """
        Performs file magic while maintaining compatibility with different
        libraries.
        """

        if hasattr(magic, "open"):
            handle = magic.open(magic.MAGIC_MIME_TYPE if mime else magic.MAGIC_NONE)
            try:
                handle.load()
                return handle.file(indata)
            except magic.MagicException:
                return None
            finally:
                handle.close()
        try:
            return magic.Magic(mime=mime).from_file(indata)
        except magic.MagicException:
            return None

    @staticmethod
    def io_md5(target):
        """
        Performs MD5 with a block size of 64kb.
        """
        blocksize = 65536
        hasher = hashlib.md5()

        with open(target, 'rb') as ifp:
            buf = ifp.read(blocksize)
            while buf:
                hasher.update(buf)
                buf = ifp.read(blocksize)
            return hasher.hexdigest()

    @staticmethod
    def io_rm(target):
        """
        Attempts to recursively delete a directory.
        """
        shutil.rmtree(target, onerror=Extractor._io_err)

    @staticmethod
    def _io_err(function, path, excinfo):
        """
        Internal function used by '_rm' to print out errors.
        """
        print(("!! %s: Cannot delete %s!\n%s" % (function, path, excinfo)))

    @staticmethod
    def io_find_rootfs(start, recurse=True):
        """
        Attempts to find a Linux root directory.
        """

        # A firmware symlink is data for the guest. Never descend through it
        # on the host, even when it is the only entry in a wrapper directory.
        path = start
        if os.path.islink(path):
            return (False, start)
        while True:
            with os.scandir(path) as entries:
                children = list(entries)
            dirs = [entry for entry in children if entry.is_dir(follow_symlinks=False)]
            if len(children) != 1 or len(dirs) != 1:
                break
            path = dirs[0].path

        count = 0
        for entry in dirs:
            if entry.name in Extractor.UNIX_DIRS:
                with os.scandir(entry.path) as contents:
                    count += next(contents, None) is not None
        if count >= Extractor.UNIX_THRESHOLD:
            return (True, path)

        if recurse:
            for entry in dirs:
                res = Extractor.io_find_rootfs(entry.path, False)
                if res[0]:
                    return res

        return (False, start)

    def extract(self):
        """
        Extract each input once, optionally using worker processes.
        """
        def inputs():
            if os.path.isdir(self._input):
                output = os.path.realpath(self.output_dir) if self.output_dir else None
                for root, dirs, names in os.walk(self._input):
                    dirs[:] = [d for d in dirs if os.path.realpath(os.path.join(root, d)) != output]
                    for name in names:
                        path = os.path.join(root, name)
                        if not os.path.islink(path) and os.path.isfile(path):
                            yield path
            elif os.path.isfile(self._input):
                yield self._input

        if self.output_dir:
            os.makedirs(self.output_dir, exist_ok=True)

        if self.parallel:
            with multiprocessing.Pool() as pool:
                for _ in pool.imap_unordered(self._extract_item, inputs(), chunksize=1):
                    pass
        else:
            for item in inputs():
                self._extract_item(item)

    def _extract_item(self, path):
        """
        Wrapper function that creates an ExtractionItem and calls the extract()
        method.
        """

        self.visited.clear()
        ExtractionItem(self, path, 0, self.image_id, self.debug).extract()

class ExtractionItem(object):
    """
    Class that encapsulates the state of a single item that is being extracted.
    """

    # Maximum recursion breadth and depth
    RECURSION_BREADTH = 10
    RECURSION_DEPTH = 3
    database = None

    def __init__(self, extractor, path, depth, tag=None, debug=False):
        # Temporary directory
        self.temp = None

        # Recursion depth counter
        self.depth = depth

        # Reference to parent extractor object
        self.extractor = extractor

        # File path
        self.item = path

        self.debug = debug

        # Database connection
        if self.extractor.database:
            import psycopg2
            self.database = psycopg2.connect(database="firmware",
                                             user="firmadyne",
                                             password=os.environ.get("FIRMAE_DB_PASSWORD", "firmadyne"),
                                             host=self.extractor.database,
                                             port=os.environ.get("FIRMAE_DB_PORT") or None)

        # Checksum
        self.checksum = Extractor.io_md5(path)

        # Tag
        self.tag = tag if tag else self.generate_tag()

        # Output file path and filename prefix
        self.output = os.path.join(self.extractor.output_dir, self.tag) if \
                                   self.extractor.output_dir else None

        # Status, with terminate indicating early termination for this item
        self.terminate = False
        self.status = None
        self.update_status()

    def __del__(self):
        if self.database:
            self.database.close()

        if self.temp:
            self.printf(">> Cleaning up %s..." % self.temp)
            Extractor.io_rm(self.temp)

    def printf(self, fmt):
        """
        Prints output string with appropriate depth indentation.
        """
        if self.debug:
            print(("\t" * self.depth + fmt))
        pass

    def generate_tag(self):
        """
        Generate the filename tag.
        """
        if not self.database:
            return os.path.basename(self.item) + "_" + self.checksum

        cur = None
        try:
            image_id = None
            cur = self.database.cursor()
            if self.extractor.brand:
                brand = self.extractor.brand
            else:
                brand = os.path.relpath(self.item).split(os.path.sep)[0]
            cur.execute("SELECT id FROM brand WHERE name=%s", (brand, ))
            brand_id = cur.fetchone()
            if not brand_id:
                cur.execute("INSERT INTO brand (name) VALUES (%s) RETURNING id",
                            (brand, ))
                brand_id = cur.fetchone()
            if brand_id:
                cur.execute("SELECT id FROM image WHERE hash=%s",
                            (self.checksum, ))
                image_id = cur.fetchone()
                if not image_id:
                    cur.execute("INSERT INTO image (filename, brand_id, hash) \
                                VALUES (%s, %s, %s) RETURNING id",
                                (os.path.basename(self.item), brand_id[0],
                                 self.checksum))
                    image_id = cur.fetchone()
            self.database.commit()
        except BaseException:
            traceback.print_exc()
            self.database.rollback()
        finally:
            if cur:
                cur.close()

        if image_id:
            self.printf(">> Database Image ID: %s" % image_id[0])

        return str(image_id[0]) if \
               image_id else os.path.basename(self.item) + "_" + self.checksum

    def get_kernel_status(self):
        """
        Get the flag corresponding to the kernel status.
        """
        return self.extractor.kernel_done

    def get_rootfs_status(self):
        """
        Get the flag corresponding to the root filesystem status.
        """
        return self.extractor.rootfs_done

    def update_status(self):
        """
        Updates the status flags using the tag to determine completion status.
        """
        kernel_done = self._output_exists(self.get_kernel_path()) \
            if self.extractor.do_kernel and self.output \
            else not self.extractor.do_kernel

        rootfs_done = self._output_exists(self.get_rootfs_path()) \
            if self.extractor.do_rootfs and self.output \
            else not self.extractor.do_rootfs

        self.status = (kernel_done, rootfs_done)
        self.extractor.kernel_done = kernel_done
        self.extractor.rootfs_done = rootfs_done

        if self.database and kernel_done and self.extractor.do_kernel:
            self.update_database("kernel_extracted", "True")

        if self.database and rootfs_done and self.extractor.do_rootfs:
            self.update_database("rootfs_extracted", "True")

        return self.get_status()

    def _publish(self, suffix, write):
        """Publish only completed output. A partial file must not satisfy a retry."""
        dest = self.output + suffix
        self._check_workspace(os.path.dirname(dest))
        with tempfile.TemporaryDirectory(dir=os.path.dirname(dest)) as stage:
            base = os.path.join(stage, "image")
            write(base)
            # tarfile's stream writer ignores short writes, so a full workspace
            # can truncate the archive without an error. Nothing frees space
            # between the write and this check.
            self._check_workspace(stage)
            os.replace(base + suffix, dest)

    def _check_workspace(self, path):
        """Stop, publishing nothing, once the worker's quota'd workspace
        (--image-id) is (nearly) full or ran full earlier."""
        if self.extractor.out_of_space or (self.extractor.image_id and workspace_full(path)):
            self.extractor.out_of_space = True
            raise self._full_error()

    def _full_error(self):
        return WorkspaceFull(errno.ENOSPC, QUOTA_HINT if self.extractor.image_id
                             else os.strerror(errno.ENOSPC))

    def _output_exists(self, path):
        return os.path.isfile(path) or os.path.basename(path) in self.extractor.done

    UPDATABLE_FIELDS = ("kernel_extracted", "rootfs_extracted", "kernel_version")

    def update_database(self, field, value):
        """
        Update a given field in the database.

        `value` can come from the firmware (kernel_version is binwalk's
        description of the image), so it is passed as a parameter; the column
        name is checked against a fixed list (SECURITY.md S14).
        """
        if field not in self.UPDATABLE_FIELDS:
            raise ValueError("invalid image field: %r" % (field, ))
        ret = True
        cur = None
        if self.database:
            try:
                cur = self.database.cursor()
                cur.execute("UPDATE image SET " + field + "=%s WHERE id=%s",
                            (value, self.tag))
                self.database.commit()
            except BaseException:
                ret = False
                traceback.print_exc()
                self.database.rollback()
            finally:
                if cur:
                    cur.close()
        return ret

    def get_status(self):
        """
        Returns True if early terminate signaled, extraction is complete,
        otherwise False.
        """
        return True if self.terminate or all(i for i in self.status) else False

    def get_kernel_path(self):
        """
        Return the full path (including filename) to the output kernel file.
        """
        return self.output + ".kernel" if self.output else None

    def get_rootfs_path(self):
        """
        Return the full path (including filename) to the output root filesystem
        file.
        """
        return self.output + ".tar.gz" if self.output else None

    def extract(self):
        """
        Perform the actual extraction of firmware updates, recursively. Returns
        True if extraction complete, otherwise False.
        """
        self.printf("\n" + self.item.encode("utf-8", "replace").decode("utf-8"))

        # check if item is complete
        if self.get_status():
            self.printf(">> Skipping: completed!")
            return True

        # check if exceeding recursion depth
        if self.depth > ExtractionItem.RECURSION_DEPTH:
            self.printf(">> Skipping: recursion depth %d" % self.depth)
            return self.get_status()

        # check if checksum is in visited set
        self.printf(">> MD5: %s" % self.checksum)
        with Extractor.visited_lock:
            # Skip the same checksum only in the same status
            # asus_latest(FW_RT_N12VP_30043804057.zip) firmware
            if (self.checksum in self.extractor.visited and
                    self.extractor.visited[self.checksum] == self.status):
                self.printf(">> Skipping: %s..." % self.checksum)
                return self.get_status()
            else:
                self.extractor.visited[self.checksum] = self.status

        # check if filetype is blacklisted
        if self._check_blacklist():
            return self.get_status()

        try:
            prev_cwd = os.getcwd()
        except OSError:
            prev_cwd = None

        # create working directory
        self.temp = tempfile.mkdtemp()

        try:
            # Move to temporary directory so binwalk does not write to input
            os.chdir(self.temp)
            return self._extract_in_temp()
        finally:
            # Always leave the temp dir and delete it (also on SIGINT/SIGTERM
            # turned into exceptions, or on any error).
            if prev_cwd:
                try:
                    os.chdir(prev_cwd)
                except OSError:
                    pass
            self.printf(">> Cleaning up %s..." % self.temp)
            Extractor.io_rm(self.temp)
            self.temp = None

    def _extract_in_temp(self):
        """
        Run binwalk on the item inside self.temp. Returns True if extraction
        is complete, otherwise False.
        """
        try:
            self.printf(">> Tag: %s" % self.tag)
            self.printf(">> Temp: %s" % self.temp)
            self.printf(">> Status: Kernel: %s, Rootfs: %s, Do_Kernel: %s, \
                Do_Rootfs: %s" % (self.get_kernel_status(),
                                  self.get_rootfs_status(),
                                  self.extractor.do_kernel,
                                  self.extractor.do_rootfs))

            check = (lambda: self._check_workspace(self.temp)) if self.extractor.image_id else None
            with checked_extractors(check):
                modules = binwalk.scan(self.item, *binwalk_args(), "-C", self.temp,
                                       signature=True, quiet=True)
            # binwalk keeps its modules' exceptions (also check() above) in .errors
            for module in modules:
                for error in getattr(module, "errors", None) or ():
                    if is_quota_error(getattr(error, "exception", None)):
                        self.extractor.out_of_space = True
                        raise self._full_error() from error.exception
            self._check_workspace(self.temp)
            for module in modules:
                directory = module.extractor.directory
                if directory:
                    path = os.path.abspath(directory)
                    base = os.path.realpath(self.temp)
                    if os.path.commonpath([base, path]) != base or os.path.realpath(path) != path:
                        continue
                prev_entry = None
                for entry in module.results:
                    desc = entry.description
                    dir_name = module.extractor.directory

                    if prev_entry and prev_entry.description == desc and \
                            'Zlib comparessed data' in desc:
                        continue
                    prev_entry = entry

                    self.printf('========== Depth: %d ===============' % self.depth)
                    self.printf("Name: %s" % self.item)
                    self.printf("Desc: %s" % desc)
                    self.printf("Directory: %s" % dir_name)

                    self._check_firmware(module, entry)

                    if not self.get_rootfs_status():
                        self._check_rootfs(module, entry)

                    if not self.get_kernel_status():
                        self._check_kernel(module, entry)

                    if self.update_status():
                        self.printf(">> Skipping: completed!")
                        return True
                    else:
                        self._check_recursive(module, entry)


        except Exception as exc:
            if is_quota_error(exc):
                self.extractor.out_of_space = True
                if isinstance(exc, WorkspaceFull):
                    raise
                raise self._full_error() from exc
            print ("ERROR: ", self.item)
            traceback.print_exc()

        return False

    def _check_blacklist(self):
        """
        Check if this file is blacklisted for analysis based on file type.
        """
        real_path = os.path.realpath(self.item)

#        print ("------ blacklist checking --------------")
#        print (self.item)
#        print (real_path)
        # First, use MIME-type to exclude large categories of files
        filetype = Extractor.magic(real_path.encode("utf-8", "surrogateescape"),
                                   mime=True)
#        print (filetype)
        if filetype:
            if any(s in filetype for s in ["application/x-executable",
                                           "application/x-dosexec",
                                           "application/x-object",
                                           "application/x-sharedlib",
                                           "application/pdf",
                                           "application/msword",
                                           "image/", "text/", "video/"]):
                self.printf(">> Skipping: %s..." % filetype)
                return True

        # Next, check for specific file types that have MIME-type
        # 'application/octet-stream'
        filetype = Extractor.magic(real_path.encode("utf-8", "surrogateescape"))
        if filetype:
            if any(s in filetype for s in ["executable", "universal binary",
                                           "relocatable", "bytecode", "applet",
                                           "shared"]):
                self.printf(">> Skipping: %s..." % filetype)
                return True

#        print (filetype)
#        print ('-=----------------------------')
        # Finally, check for specific file extensions that would be incorrectly
        # identified
        black_lists = ['.dmg', '.so', '.so.0']
        for black in black_lists:
            if self.item.endswith(black):
                self.printf(">> Skipping: %s..." % (self.item))
                return True

        return False

    def _check_firmware(self, module, entry):
        """
        If this file is of a known firmware type, directly attempt to extract
        the kernel and root filesystem.
        """
        dir_name = module.extractor.directory
        desc = entry.description
        if 'header' in desc:
            # uImage
            if "uImage header" in desc:
                if not self.get_kernel_status() and "OS Kernel Image" in desc:
                    kernel_offset = entry.offset + 64
                    kernel_size = 0

                    for stmt in desc.split(','):
                        if "image size:" in stmt:
                            kernel_size = int(''.join(
                                i for i in stmt if i.isdigit()), 10)

                    if kernel_size != 0 and kernel_offset + kernel_size \
                        <= os.path.getsize(self.item):
                        self.printf(">>>> %s" % desc)

                        tmp_fd, tmp_path = tempfile.mkstemp(dir=self.temp)
                        os.close(tmp_fd)
                        Extractor.io_dd(self.item, kernel_offset,
                                        kernel_size, tmp_path)
                        kernel = ExtractionItem(self.extractor, tmp_path,
                                                self.depth, self.tag, self.debug)
                        return kernel.extract()
                # elif "RAMDisk Image" in entry.description:
                #     self.printf(">>>> %s" % entry.description)
                #     self.printf(">>>> Skipping: RAMDisk / initrd")
                #     self.terminate = True
                #     return True

            # TP-Link or TRX
            elif not self.get_kernel_status() and \
                not self.get_rootfs_status() and \
                "rootfs offset: " in desc and "kernel offset: " in desc:
                image_size = os.path.getsize(self.item)
                header_size = 0
                kernel_offset = 0
                kernel_size = 0
                rootfs_offset = 0
                rootfs_size = 0

                for stmt in desc.split(','):
                    if "header size" in stmt:
                        header_size = int(stmt.split(':')[1].split()[0])
                    elif "kernel offset:" in stmt:
                        kernel_offset = int(stmt.split(':')[1], 16)
                    elif "kernel length:" in stmt:
                        kernel_size = int(stmt.split(':')[1], 16)
                    elif "rootfs offset:" in stmt:
                        rootfs_offset = int(stmt.split(':')[1], 16)
                    elif "rootfs length:" in stmt:
                        rootfs_size = int(stmt.split(':')[1], 16)

                # add entry offset
                kernel_offset += entry.offset
                rootfs_offset += entry.offset + header_size

                # compute sizes if only offsets provided
                if rootfs_offset < kernel_offset:
                    if rootfs_size == 0:
                        rootfs_size = kernel_offset - rootfs_offset
                    if kernel_size == 0:
                        kernel_size = image_size - kernel_offset
                elif rootfs_offset > kernel_offset:
                    if kernel_size == 0:
                        kernel_size = rootfs_offset - kernel_offset
                    if rootfs_size == 0:
                        rootfs_size = image_size - rootfs_offset

                self.printf('image size: %d' % image_size)
                self.printf('rootfs offset: %d' % rootfs_offset)
                self.printf('rootfs size: %d' % rootfs_size)
                self.printf('kernel offset: %d' % kernel_offset)
                self.printf('kernel size: %d' % kernel_size)

                # ensure that computed values are sensible
                if kernel_size > 0 and rootfs_size > 0 and \
                        kernel_offset + kernel_size <= image_size and \
                        rootfs_offset + rootfs_size <= image_size:
                    self.printf(">>>> %s" % desc)

                    tmp_fd, tmp_path = tempfile.mkstemp(dir=self.temp)
                    os.close(tmp_fd)
                    Extractor.io_dd(self.item, kernel_offset, kernel_size,
                                    tmp_path)
                    kernel = ExtractionItem(self.extractor, tmp_path,
                                            self.depth, self.tag, self.debug)
                    kernel.extract()

                    tmp_fd, tmp_path = tempfile.mkstemp(dir=self.temp)
                    os.close(tmp_fd)
                    Extractor.io_dd(self.item, rootfs_offset, rootfs_size,
                                    tmp_path)
                    rootfs = ExtractionItem(self.extractor, tmp_path,
                                            self.depth, self.tag, self.debug)
                    rootfs.extract()
                    return True
        return False

    def _check_kernel(self, module, entry):
        """
        If this file contains a kernel version string, assume it is a kernel.
        Only Linux kernels are currently extracted.
        """
        dir_name = module.extractor.directory
        desc = entry.description
        if 'kernel' in desc:
            if self.get_kernel_status(): return True
            else:
                if "kernel version" in desc:
                    if self.extractor.version_file:
                        with open(self.extractor.version_file, "wb") as f:
                            f.write(desc[:1024].encode("utf-8", errors="replace"))
                    else:
                        self.update_database("kernel_version", desc)
                    if "Linux" in desc:
                        if self.get_kernel_path():
                            self._publish(".kernel", lambda base: shutil.copy(self.item, base + ".kernel"))
                        else:
                            self.extractor.do_kernel = False
                        self.printf(">>>> %s" % desc)
                        return True
                    # VxWorks, etc
                    else:
                        self.printf(">>>> Ignoring: %s" % desc)
        return False

    def _check_rootfs(self, module, entry):
        """
        If this file contains a known filesystem type, extract it.
        """
        dir_name = module.extractor.directory
        desc = entry.description
        if 'filesystem' in desc or 'archive' in desc or 'compressed' in desc:
            if self.get_rootfs_status(): return True
            else:
                if dir_name:
                    unix = Extractor.io_find_rootfs(dir_name)
                    if not unix[0]:
                        self.printf(">>>> Extraction failed!")
                        return False

                    self.printf(">>>> Found Linux filesystem in %s!" % unix[1])
                    if self.output:
                        self._publish(".tar.gz", lambda base: archive_rootfs(base, unix[1]))
                    else:
                        self.extractor.do_rootfs = False
                    return True
        return False

    # treat both archived and compressed files using the same pathway. this is
    # because certain files may appear as e.g. "xz compressed data" but still
    # extract into a root filesystem.
    def _check_recursive(self, module, entry):
        """
        Unified implementation for checking both "archive" and "compressed"
        items.
        """
        dir_name = module.extractor.directory
        desc = entry.description
        # filesystem for the netgear WNR2000 firmware (kernel in Squashfs)
        if 'filesystem' in desc or 'archive' in desc or 'compressed' in desc:
            if dir_name:
                self.printf(">> Recursing into %s ..." % desc)
                count = 0
                for root, dirs, files in os.walk(dir_name):
                    # sort both descending alphabetical and increasing
                    # length
                    files.sort()
                    files.sort(key=len)
                    if (not self.extractor.do_rootfs or self.get_rootfs_status()) and 'bin' in dirs and 'lib' in dirs:
                        break

                    # handle case where original file name is restored; put
                    # it to front of queue
                    if desc and "original file name:" in desc:
                        orig = None
                        for stmt in desc.split(","):
                            if "original file name:" in stmt:
                                orig = stmt.split("\"")[1]
                        if orig and orig in files:
                            files.remove(orig)
                            files.insert(0, orig)

                    for filename in files:
#                        if count > ExtractionItem.RECURSION_BREADTH:
#                            self.printf(">> Skipping: recursion breadth %d"\
#                                % ExtractionItem.RECURSION_BREADTH)
#                            return False

                        path = os.path.join(root, filename)
                        if os.path.islink(path) or not os.path.isfile(path):
                            continue
                        new_item = ExtractionItem(self.extractor,
                                                  path,
                                                  self.depth + 1,
                                                  self.tag,
                                                  self.debug)
                        if new_item.extract():
                            if self.update_status():
                                return True

                        count += 1
        return False

def psql_check(psql_ip):
    try:
        import psycopg2
        conn = psycopg2.connect(database="firmware",
                                user="firmadyne",
                                password=os.environ.get("FIRMAE_DB_PASSWORD", "firmadyne"),
                                host=psql_ip,
                                port=os.environ.get("FIRMAE_DB_PORT") or None)
        conn.close()
        return True

    except Exception as e:
        print("[-] Cannot connect to the PostgreSQL server (%s): %s" %
              (psql_ip, str(e).strip() or type(e).__name__), file=sys.stderr)
        return False

def _terminate(signum, frame):
    """Turn SIGTERM into an exception so cleanup (finally) blocks run."""
    raise SystemExit(128 + signum)

def main():
    parser = argparse.ArgumentParser(description="Extracts filesystem and \
        kernel from Linux-based firmware images")
    parser.add_argument("input", action="store", help="Input file or directory")
    parser.add_argument("output", action="store", nargs="?", default="images",
                        help="Output directory for extracted firmware")
    parser.add_argument("-sql", dest="sql", action="store", default=None,
                        help="Hostname of SQL server")
    parser.add_argument("-nf", dest="rootfs", action="store_false",
                        default=True, help="Disable extraction of root \
                        filesystem (may decrease extraction time)")
    parser.add_argument("-nk", dest="kernel", action="store_false",
                        default=True, help="Disable extraction of kernel \
                        (may decrease extraction time)")
    parser.add_argument("-np", dest="parallel", action="store_false",
                        default=True, help="Disable parallel operation \
                        (may increase extraction time)")
    parser.add_argument("-b", dest="brand", action="store", default=None,
                        help="Brand of the firmware image")
    parser.add_argument("-d", dest="debug", action="store_true", default=False,
                        help="Print debug information")
    parser.add_argument("--done-list", dest="done_list", action="store", default=None,
                        help="File with output names (one per line, e.g. 12.tar.gz) \
                        that are already extracted elsewhere")
    parser.add_argument("--image-id", help="Use the numeric image ID supplied by the host in offline mode")
    parser.add_argument("--version-file", help="Write the detected kernel description for the host")
    arg = parser.parse_args()
    if arg.image_id is not None:
        if not (arg.image_id.isascii() and arg.image_id.isdigit() and not arg.sql and os.path.isfile(arg.input)):
            parser.error("--image-id requires a numeric ID, one input file and offline operation")
    elif arg.version_file:
        parser.error("--version-file requires --image-id")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("Run the extractor as an unprivileged user. The FirmAE pipeline "
              "uses the firmae-extract account by default.", file=sys.stderr)
        return 1

    if os.path.realpath(arg.input) == os.path.realpath(arg.output):
        print("[-] Maybe something is wrong. Please check input and output")
        parser.print_help()
        return 2

    if arg.debug:
        print("[*] Input : %s" % arg.input)
        print("[*] Output: %s" % arg.output)

    if arg.image_id:
        try:
            restrict_worker_connections()
            restrict_worker_writes(os.path.dirname(os.path.abspath(arg.output)))
        except (ImportError, OSError, RuntimeError, ValueError) as exc:
            print("Cannot isolate extraction worker: %s" % exc, file=sys.stderr)
            return 1
    elif not (arg.debug or psql_check(arg.sql)):
        return 1

    if arg.done_list and hasattr(os, "geteuid") and os.geteuid() != 0:
        # Measured (WP-B2 phase 2): as root the extraction tools write the
        # image's modes as they are; not as root the umask masks them (0775 ->
        # 0755 for 2040 files of DIR-868L). Only in the staging mode of
        # FIRMAE_EXTRACT_USER (--done-list): everything is created inside its
        # 0700 workspace and root re-packs the output. Run directly by a user
        # into images/, the umask stays.
        os.umask(0)

    done = ()
    if arg.done_list:
        with open(arg.done_list, errors="replace") as f:
            done = [line.strip() for line in f if line.strip()]

    signal.signal(signal.SIGTERM, _terminate)
    extract = Extractor(arg.input,  arg.output,   arg.rootfs,
                        arg.kernel, arg.parallel, arg.sql,
                        arg.brand,  arg.debug, done)
    extract.image_id = arg.image_id
    extract.version_file = arg.version_file
    try:
        extract.extract()
    except Exception as exc:
        if not is_quota_error(exc):
            raise
        print("[-] Extraction stopped: %s" % (QUOTA_HINT if arg.image_id else os.strerror(errno.ENOSPC)),
              file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
