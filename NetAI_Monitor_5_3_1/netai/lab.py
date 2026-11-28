"""Laboratório TCP real em loopback; não modifica firewall, DNS ou adaptadores."""
import socket
import threading

class Lab:
    def __init__(self):
        self.server = None
        self.thread = None
        self.port = None
        self.lock = threading.Lock()
        self.failure_at = None

    def start(self):
        with self.lock:
            if self.server is not None:
                return
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                server.bind(('127.0.0.1', self.port or 0))
                server.listen(16)
                server.settimeout(.2)
            except Exception:
                server.close()
                raise
            self.port = server.getsockname()[1]
            self.server = server
            self.thread = threading.Thread(target=self._serve,args=(server,),daemon=True)
            self.thread.start()

    def _serve(self, server):
        while self.server is server:
            try:
                conn, _ = server.accept()
                # Deixar o cliente de medição encerrar primeiro evita TIME_WAIT
                # na porta do listener, importante para reinício no Windows.
                conn.settimeout(.2)
                try:
                    conn.recv(1)
                except OSError:
                    pass
                finally:
                    conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        with self.lock:
            server, thread = self.server, self.thread
            self.server = None
            if server:
                server.close()
            if thread:
                thread.join(timeout=1)

    def fail(self):
        import time
        self.failure_at = time.time()
        self.stop()
        return self.failure_at
