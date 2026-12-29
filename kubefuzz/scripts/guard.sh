# guarded CMD...: runs a build and stops all of it when the disk is nearly full.
# The build's temporary files always go away: Go's second copy of every package
# (GOTMPDIR) and the linker's object files (TMPDIR).
guarded() {
  python3 - "$@" <<'P'
import os, shutil, signal, subprocess, sys, tempfile, time
tmp = tempfile.mkdtemp(prefix="kubefuzz-build-")
p = subprocess.Popen(sys.argv[1:], start_new_session=True, env=dict(os.environ, GOTMPDIR=tmp, TMPDIR=tmp))
try:
    while p.poll() is None:
        if shutil.disk_usage(".").free < 700 * 2**20:
            print("less than 700 MB of disk free, stopping the build", file=sys.stderr)
            break
        time.sleep(0.5)
finally:
    if p.poll() is None:
        os.killpg(p.pid, signal.SIGINT)  # go removes its temporary files
        try:
            p.wait(20)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
    p.wait()
    shutil.rmtree(tmp, ignore_errors=True)
sys.exit(p.wait())
P
}
