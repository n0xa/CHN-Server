import pytest
import subprocess
import testinfra
import time
import sys

if sys.platform == "win32":
    # testinfra 11.0 encodes commands to bytes before Popen, but Python
    # 3.15 rejects bytes args on Windows. Keep commands as str locally.
    from testinfra.backend.base import BaseBackend
    from testinfra.backend.docker import DockerBackend

    BaseBackend.encode = lambda self, data: data

    # Docker commands run through cmd.exe -> docker.exe on Windows hosts,
    # which mangles testinfra's POSIX-style single quotes. Double quotes
    # survive the hop and reach /bin/sh -c intact.
    def _win_quote(command, *args):
        if not args:
            return command
        return command % tuple('"{}"'.format(a) for a in args)

    DockerBackend.quote = staticmethod(_win_quote)


# scope='session' uses the same container for all the tests;
# scope='function' uses a new container per test function.
@pytest.fixture(scope='session')
def host(request):
    # build locally
    sys.stderr.write("Building locally\n")
    subprocess.check_call([
        'docker', 'build', '-t', 'chn-server-test',
        '-f', 'Dockerfile', '.'])
    # run a container
    docker_id = subprocess.check_output(
        ['docker', 'run', '-d', 'chn-server-test']).decode().strip()
    # return a testinfra connection to the container
    yield testinfra.get_host("docker://" + docker_id)

    subprocess.check_output(["docker", "exec", docker_id, "date"])

    # at the end of the test suite, destroy the container
    subprocess.check_call(['docker', 'rm', '-f', docker_id])


def test_ports_listening(host):
    print("Testing testing")
    # Sleep a few seconds until things come up
    time.sleep(15)
    print(host.check_output("netstat -anlpt"))
    print(host.socket.get_listening_sockets())
    assert host.socket("tcp://0.0.0.0:80").is_listening
    assert host.socket("tcp://0.0.0.0:443").is_listening
