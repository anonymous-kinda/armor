import logging
import time
import contextvars
import functools
import inspect
from contextlib import contextmanager

# Context variables carried into every log record, so any line anywhere in the
# call stack - even deep inside eligibility_engine.py - shows which run,
# region, and pipeline phase it happened in without changing the log call itself.
region_context = contextvars.ContextVar("region_context", default="GLOBAL")
run_id_context = contextvars.ContextVar("run_id_context", default="-")
phase_context = contextvars.ContextVar("phase_context", default="-")


class PipelineContextFilter(logging.Filter):
    """Logging filter that injects region/run_id/phase context into every log record."""
    def filter(self, record):
        record.region = region_context.get()
        record.run_id = run_id_context.get()
        record.phase = phase_context.get()
        return True


def set_region_context(region: str):
    """Helper to set the region context."""
    region_context.set(region)

def set_run_id(run_id: str):
    """Helper to set the run correlation ID (one per pipeline invocation)."""
    run_id_context.set(run_id)

def get_run_id() -> str:
    """The current run correlation ID. Read by Phase 7 so every exported line
    can be attributed to the run that produced it, the same id every log line
    for this invocation already carries."""
    return run_id_context.get()


def set_phase(phase: str):
    """Helper to set the current pipeline phase context."""
    phase_context.set(phase)

def get_phase() -> str:
    """Helper to get the current pipeline phase context."""
    return phase_context.get()


@contextmanager
def phase(name: str):
    """
    Wraps a block of pipeline work with phase context + entry/exit/timing logs.

    Every log line emitted anywhere during the block - including from other
    modules the phase calls into - is tagged with this phase name via
    PipelineContextFilter, with zero changes needed to those leaf-level log calls.

        with phase("Phase 2: AD Enrichment"):
            ...
    """
    logger = logging.getLogger("armor_phase")
    previous = get_phase()
    set_phase(name)
    start = time.perf_counter()
    logger.info(f"ENTER {name}")
    try:
        yield
    finally:
        elapsed = time.perf_counter() - start
        logger.info(f"EXIT {name} ({elapsed:.2f}s)")
        set_phase(previous)


def debug_trace(func):
    """
    Decorator that logs function entry (with arguments) and exit (with return values)
    when the logger is set to DEBUG mode. In INFO mode or higher, this has almost zero overhead.
    """
    # Extract module name where the function is defined to get the right logger
    logger = logging.getLogger(func.__module__)

    # Computed once, at decoration time (module import), not per call.
    # inspect.signature() introspects the function's code object/defaults/
    # annotations - real work - and decorated functions like
    # EligibilityEngine.evaluate_vulnerability/evaluate_asset are called once
    # per vuln/per asset, so recomputing it on every call was real, avoidable
    # overhead in DEBUG mode multiplied by a full scan's worth of vulns.
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        signature = None

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        if not logger.isEnabledFor(logging.DEBUG):
            return func(*args, **kwargs)

        func_name = func.__qualname__

        # Format arguments (safely)
        try:
            if signature is None:
                raise ValueError("no signature available")
            # Bind arguments to signature to handle defaults and names nicely
            bound_args = signature.bind(*args, **kwargs)
            bound_args.apply_defaults()
            arg_strs = []
            for k, v in bound_args.arguments.items():
                if k == 'self':
                    continue # Skip 'self' to avoid massive object dumps
                val_str = repr(v)
                if len(val_str) > 100:
                    val_str = val_str[:97] + "..."
                arg_strs.append(f"{k}={val_str}")
            args_formatted = ", ".join(arg_strs)
        except Exception:
            # Fallback if signature binding fails for some reason
            args_formatted = f"args={len(args)}, kwargs={list(kwargs.keys())}"

        logger.debug(f"[CALL] {func_name}({args_formatted})")
        
        start_time = time.perf_counter()
        try:
            result = func(*args, **kwargs)
            elapsed = time.perf_counter() - start_time
            
            # Format return value
            res_str = repr(result)
            if len(res_str) > 100:
                res_str = res_str[:97] + "..."
                
            logger.debug(f"[RETURN] {func_name} -> {res_str} ({elapsed:.4f}s)")
            return result
        except Exception as e:
            elapsed = time.perf_counter() - start_time
            logger.debug(f"[EXCEPTION] {func_name} raised {e.__class__.__name__}: {e} ({elapsed:.4f}s)")
            raise

    return wrapper
