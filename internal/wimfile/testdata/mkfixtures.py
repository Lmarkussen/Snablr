import os, random, struct, subprocess, shutil, sys
out = sys.argv[1]
src = os.path.join(out, "src"); src2 = os.path.join(out, "src2")
shutil.rmtree(out, ignore_errors=True)
rnd = random.Random(20261204)
def w(rel, data, base=src):
    p = os.path.join(base, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(data)
words = "deploy share account password server image boot windows driver task sequence network domain user setting profile".split()
w("Deploy/Control/Bootstrap.ini", b"[Settings]\r\nPriority=Default\r\n\r\n[Default]\r\nDeployRoot=\\\\deploy01.corp.example\\DeploymentShare$\r\nUserDomain=CORP\r\nUserID=svc_fixture\r\nUserPassword=Fixture-Bootstrap-01!\r\n")
w("Windows/Panther/unattend.xml", b"<?xml version=\"1.0\"?><unattend><AdministratorPassword><Value>Fixture-Unattend-02!</Value><PlainText>true</PlainText></AdministratorPassword></unattend>\n")
w("Windows/System32/config/SAM", b"regf" + bytes(rnd.randrange(4) for _ in range(9000)))
w("Docs/big.txt", " ".join(rnd.choice(words) for _ in range(12000)).encode())
w("Docs/random.bin", bytes(rnd.randrange(256) for _ in range(20000)))
w("Docs/empty.txt", b"")
calls = bytearray()
for i in range(4000):
    calls += b"\x55\x8b\xec\xe8" + struct.pack("<i", (1000 - len(calls) + (i % 7) * 64)) + b"\x90\x90"
w("Bin/calls.bin", bytes(calls))
w("Unicode/Æøå-fil.txt", "Hemmelig fil æøå\n".encode())
w("Deep/a/b/c/d/e/f.txt", b"deep file\n")
w("Image2/second.txt", b"second image file\n", base=src2)
for name, args in [("none", ["--compress=none"]), ("xpress", ["--compress=XPRESS"]), ("lzx", ["--compress=LZX"]), ("lzx64k", ["--compress=LZX", "--chunk-size=65536"])]:
    wim = os.path.join(out, name + ".wim")
    subprocess.run(["wimlib-imagex", "capture", src, wim, "Fixture"] + args, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["wimlib-imagex", "append", src2, wim, "Second"], check=True, stdout=subprocess.DEVNULL)
shutil.rmtree(src); shutil.rmtree(src2)
for f in sorted(os.listdir(out)): print(f, os.path.getsize(os.path.join(out, f)))
