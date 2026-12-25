# Contributing

```bash
git clone https://github.com/Exosy/sigprobe.git
cd sigprobe
python -m pip install -e .
python -m unittest discover -t . -s tests
```

There are no runtime dependencies, and it should stay that way.

**Adding a scheme.** Subclass `Scheme` in `src/sigprobe/schemes.py` and add it to `SCHEMES`. Link the provider's documentation in the docstring and test against an example the provider publishes, not one you computed with the same code. Add a correct receiver to `tests/receivers.py`.

**Adding a case.** Each case needs a receiver in `tests/receivers.py` that makes exactly that mistake, and a test showing that the new case catches it while the correct receivers still pass. If well-known official libraries fail the case, make it advisory.

Never paste real secrets into issues, tests or examples.
