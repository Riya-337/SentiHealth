"""A model file that is unsigned, replaced or listed with a wrong hash is never unpickled."""
import os
import pickle

import pytest

import model_integrity as mi


@pytest.fixture
def models(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTIHEALTH_MODEL_KEY", "11" * 32)
    monkeypatch.delenv("SENTIHEALTH_ALLOW_UNSIGNED_MODELS", raising=False)
    (tmp_path / "m.pkl").write_bytes(pickle.dumps({"ok": 1}))
    return tmp_path


def test_signed_model_loads(models):
    mi.seal(str(models))
    assert mi.verified_pickle_load(str(models / "m.pkl")) == {"ok": 1}


def test_unsigned_model_is_refused_unless_development_flag_is_set(models, monkeypatch):
    with pytest.raises(mi.ModelIntegrityError):
        mi.verified_pickle_load(str(models / "m.pkl"))
    monkeypatch.setenv("SENTIHEALTH_ALLOW_UNSIGNED_MODELS", "1")
    assert mi.verified_pickle_load(str(models / "m.pkl")) == {"ok": 1}


def test_replaced_model_is_refused_and_its_code_never_runs(models):
    mi.seal(str(models))
    marker = models / "ran.txt"

    class Evil:
        def __reduce__(self):
            return (open, (str(marker), "w"))

    (models / "m.pkl").write_bytes(pickle.dumps(Evil()))
    with pytest.raises(mi.ModelIntegrityError):
        mi.verified_pickle_load(str(models / "m.pkl"))
    assert not marker.exists()


def test_edited_manifest_is_refused(models):
    mi.seal(str(models))
    (models / "model_manifest.json").write_text('{"m": "0000"}')   # signature no longer matches
    with pytest.raises(mi.ModelIntegrityError):
        mi.verified_pickle_load(str(models / "m.pkl"))


def test_a_model_missing_from_the_manifest_is_refused(models):
    mi.seal(str(models))
    (models / "extra.pkl").write_bytes(pickle.dumps(1))
    with pytest.raises(mi.ModelIntegrityError):
        mi.verified_pickle_load(str(models / "extra.pkl"))


def test_signed_cache_round_trip_and_tamper_is_a_miss(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTIHEALTH_MODEL_KEY", "22" * 32)
    path = str(tmp_path / "cache.pkl")
    assert mi.read_signed_pickle(path) is None                      # nothing yet
    mi.write_signed_pickle({"rows": 3}, path)
    assert mi.read_signed_pickle(path) == {"rows": 3}
    marker = tmp_path / "ran.txt"

    class Evil:
        def __reduce__(self):
            return (open, (str(marker), "w"))

    (tmp_path / "cache.pkl").write_bytes(pickle.dumps(Evil()))
    assert mi.read_signed_pickle(path) is None                      # changed since signing: rebuilt, never unpickled
    assert not marker.exists()
    os.remove(path + ".sig")
    assert mi.read_signed_pickle(path) is None                      # unsigned is a miss too


def test_scorer_refuses_to_start_on_a_tampered_model(monkeypatch):
    # Before 2026-12-02 an integrity failure only produced a RuntimeWarning and the scorer fell back to a heuristic.
    import sys
    for p in ("ml", "core", "security"):
        sys.path.insert(0, p)
    import pytest
    import scoring_matrix
    from model_integrity import ModelIntegrityError

    def boom(path):
        raise ModelIntegrityError("changed since it was signed")
    monkeypatch.setattr(scoring_matrix, "verified_pickle_load", boom)
    monkeypatch.setattr(scoring_matrix, "models_cache", {})
    with pytest.raises(ModelIntegrityError):
        scoring_matrix.load_models()
