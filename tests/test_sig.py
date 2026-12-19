from webhooksig.engine import sign, verify

def test_sign_verify():
    s=sign('secret', b'{"a":1}', timestamp=1000)
    assert verify('secret', b'{"a":1}', s['header'], now=1001)['ok'] is True
    assert verify('secret', b'{"a":2}', s['header'], now=1001)['ok'] is False
    assert verify('secret', b'{"a":1}', s['header'], now=2000)['ok'] is False
