"""Poetry build hook: native encrypt + abi3 extension (same pipeline as setup.py)."""


def build(setup_kwargs: dict) -> None:
    from setup import poetry_build

    poetry_build(setup_kwargs)
