import sys, threading

def together(work, n=8):
    old = sys.getswitchinterval(); sys.setswitchinterval(1e-6); go = threading.Barrier(n)
    def run(): go.wait(); work()
    try:
        ts = [threading.Thread(target=run) for _ in range(n)]; [t.start() for t in ts]; [t.join() for t in ts]
    finally: sys.setswitchinterval(old)

def test_one_message_is_accepted_once():
    from webhooksig.engine import sign, verify
    for i in range(30):
        h = sign('s', b'x', timestamp=1000+i)['header']; seen = {}; got = []
        together(lambda: got.append(verify('s', b'x', h, now=1000, seen=seen)['ok'])); assert sum(got) == 1
