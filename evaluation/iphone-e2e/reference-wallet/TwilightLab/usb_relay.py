"""Carry the holder's loopback TLS connection across one paired USB cable to the Mac reader."""
import argparse
import select
import socket
import subprocess
import time


def relay(phone, first_bytes):
    with socket.create_connection(("127.0.0.1", 18446), timeout=5) as reader:
        reader.sendall(first_bytes)
        phone.settimeout(10)
        streams = {phone: reader, reader: phone}
        while streams:
            ready, _, _ = select.select(list(streams), [], [], 20)
            if not ready:
                return
            for source in ready:
                dest = streams[source]
                data = source.recv(65536)
                if data:
                    dest.sendall(data)
                else:
                    dest.shutdown(socket.SHUT_WR)
                    del streams[source]


def serve(device):
    # Fail immediately if another local experiment already owns the forwarder port.
    with socket.socket() as check:
        check.bind(("127.0.0.1", 18448))
    cmd = ["iproxy", "-l", "-u", device, "-s", "127.0.0.1", "18448:18447"]
    proxy = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        while proxy.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", 18448), timeout=2) as phone:
                    phone.settimeout(None)
                    first = phone.recv(65536)
                    if first:
                        relay(phone, first)
            except (OSError, TimeoutError):
                pass
            time.sleep(0.2)
        raise RuntimeError("USB forwarder exited")
    finally:
        if proxy.poll() is None:
            proxy.terminate()
        proxy.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", required=True)
    serve(parser.parse_args().device)
