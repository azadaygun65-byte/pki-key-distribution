"""
TCP üzerinden mesaj gönderip alma.

TCP bir byte akışıdır, mesaj sınırı bilmez. Bu yüzden her mesajın önüne
4 byte uzunluk yazıyoruz:   [uzunluk (4 byte)][JSON mesaj]
"""

import json
import socket
import struct

MAX_MESSAGE = 1024 * 1024  # 1 MB üstü mesajı reddet


def send_msg(sock, obj):
    """Sözlüğü JSON olarak gönderir, gönderilen byte sayısını döner."""
    data = json.dumps(obj, ensure_ascii=False).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)
    return len(data) + 4


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Bağlantı karşı taraf tarafından kapatıldı")
        buf += chunk
    return buf


def recv_msg(sock):
    """Bir mesaj okur: (sözlük, byte sayısı) döner."""
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > MAX_MESSAGE:
        raise ConnectionError("Mesaj çok büyük")
    return json.loads(_recv_exact(sock, length).decode()), length + 4


def local_ip():
    """Bu bilgisayarın yerel ağdaki IP adresi (diğer laptoplara bu yazılacak)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))   # paket gönderilmez, sadece arayüz seçilir
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()
