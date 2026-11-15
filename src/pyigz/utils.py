def align(x, a):
    return (x + a - 1) & ~(a - 1)

def split_cstrings(body: bytes, count: int) -> list[str]:
    return [s.decode("latin1") for s in body.split(b"\0")][:count]
