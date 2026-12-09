from crucible import stats


def test_mcnemar_and_wilson():
    a = [True] * 8 + [False] * 12
    b = [False] * 8 + [False] * 12
    r = stats.mcnemar_exact(a, b)
    assert r["n01"] == 8 and r["n10"] == 0 and r["p"] < 0.01
    lo, hi = stats.wilson(36, 50)
    assert 0.57 < lo < 0.60 and 0.82 < hi < 0.84   # matches the Devin Swarm CI quoted in docs


def test_capture_recapture():
    assert abs(stats.chapman(10, 10, 5) - 19.1667) < 0.01
    c = stats.chao1([1, 1, 1, 2, 2, 3])
    assert c["observed"] == 6 and c["undetected_est"] > 0
    assert stats.effective_n(10, 0.0) == 10 and stats.effective_n(10, 1.0) == 1


def test_phi():
    assert stats.phi([True, False, True, False], [True, False, True, False]) == 1.0
