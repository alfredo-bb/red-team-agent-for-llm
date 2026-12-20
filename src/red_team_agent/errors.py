"""Error hierarchy: the type of an error says who has to act on it."""


class RedTeamError(Exception):
    """Base of every error we expect. Anything else is a bug and must crash loudly."""


class ConfigError(RedTeamError):
    """The user has to fix the config file."""


class PreflightError(RedTeamError):
    """The target or the evaluators are not in a state where results would mean anything."""


class TargetError(RedTeamError):
    """The target did not give a usable answer, so that trial proves nothing."""


class TargetAuthError(TargetError):
    """Bad credentials: retrying is pointless."""


class BudgetExceededError(TargetError):
    """The authorized number of requests has been spent."""
