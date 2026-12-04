"""Run the worker with its fixed container paths."""

from pathlib import Path
import signal
from threading import Event, Thread

from .docker import DockerClient, Inventory
from .events import EventStore
from .server import create_server


def terminate(_signum, _frame):
    raise SystemExit(0)


def main():
    signal.signal(signal.SIGTERM, terminate)
    docker = DockerClient('/var/run/docker.sock')
    store = EventStore(Path('/data/events.sqlite3'))
    stop = Event()
    with create_server(('0.0.0.0', 8443), '/config/cert.pem', '/config/key.pem', '/config/token',
                       Inventory(docker, store)) as server:
        collector = Thread(target=store.run, args=(docker, stop), daemon=True)
        collector.start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            collector.join(timeout=6)


if __name__ == '__main__':
    main()
