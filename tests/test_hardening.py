import pytest
from webhooksig.engine import sign, verify
S = sign('secret', b'x', timestamp=1000)

@pytest.mark.parametrize('h', [None, '', 't=abc,v1=00', 't=1000', 't=1000,v1=\u00e9', S['header']+',v1='+'0'*64, 't=1,'+S['header'], 't=-5,v1='+'0'*64, 7])
def test_malformed_header_is_refused_without_an_exception(h):
    assert verify('secret', b'x', h, now=1000)['ok'] is False

def test_empty_secret_is_refused():
    with pytest.raises(ValueError): sign('', b'x')
    with pytest.raises(ValueError): verify('', b'x', S['header'], now=1000)

def test_replay_is_refused_with_seen():
    seen = {}
    assert verify('secret', b'x', S['header'], now=1000, seen=seen)['ok']
    assert not verify('secret', b'x', S['header'], now=1001, seen=seen)['ok']
    assert not verify('secret', b'x', S['header'], now=1300, seen=seen)['ok']

@pytest.mark.parametrize('t', [float('inf'), float('nan'), -1, True])
def test_unusable_tolerance(t):
    with pytest.raises(ValueError): verify('secret', b'x', S['header'], now=1000, tolerance_seconds=t)
