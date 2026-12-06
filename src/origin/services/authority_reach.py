"""Who reaches what: the ledger's reach rules, kept in the shared trust package (`prism.trust.reach`)
so every co-signer decides by the same rules. This name is that module, so its importers and the
tests that patch it reach the one copy."""
import sys

from prism.trust import reach as _reach

sys.modules[__name__] = _reach
