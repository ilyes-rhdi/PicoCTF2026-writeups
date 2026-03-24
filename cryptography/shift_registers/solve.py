ct = bytes.fromhex("21c1b705764e4bfdafd01e0bfdbc38d5eadf92991cdd347064e37444e517d661cea9")

def steplfsr(lfsr):
    b7 = (lfsr >> 7) & 1
    b5 = (lfsr >> 5) & 1
    b4 = (lfsr >> 4) & 1
    b3 = (lfsr >> 3) & 1

    feedback = b7 ^ b5 ^ b4 ^ b3
    lfsr = (feedback << 7) | (lfsr >> 1)
    return lfsr

for init in range(256):
    lfsr = init
    pt = bytearray()

    for c in ct:
        lfsr = steplfsr(lfsr)
        ks = lfsr
        pt.append(c ^ ks)

    try:
        s = pt.decode()
        if "picoCTF{" in s:
            print("init =", init)
            print("flag =", s)
    except UnicodeDecodeError:
        pass