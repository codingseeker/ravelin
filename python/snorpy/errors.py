class SnorpyError(Exception):
    """Base class for errors that must fail the current operation safely."""


class ValidationError(SnorpyError):
    """Policy or rule input is invalid; do not modify the kernel."""


class NftError(SnorpyError):
    """nftables could not be inspected or updated."""


class ApplyError(SnorpyError):
    """The target ruleset could not be applied."""
