import importlib


def test_init_has_version() -> None:
    if 'prguard':
        mod = importlib.import_module('prguard')
        assert hasattr(mod, '__version__')
