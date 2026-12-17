import logging
import sys
import argparse
import uuid
from pathlib import Path
try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

# Add src to path if running directly
sys.path.append(str(Path(__file__).parent.parent))

from src.config.provider import ConfigProvider
from src.services.tenable_service import TenableService
from src.services.ad_service import ADService
from src.core.approval_store import ApprovalStore
from src.core.circuit_breaker import CircuitBreaker
from src.core.pipeline import Pipeline
from src.core.state_file import QuarantineStateFile
from src.utils.audit_logger import AuditLogger
from src.utils.logging_setup import setup_logging
from src.utils.logging_utils import set_region_context, set_run_id

def main():
    # 0. Load Environment & Logging
    if load_dotenv:
        load_dotenv()
    
    # Establish base path and logs directory
    base_path = Path(__file__).parent.parent

    parser = argparse.ArgumentParser(description="ARMOR-III Risk Exposure Pipeline")
    parser.add_argument("--region", choices=["CON", "EUR", "PAC", "ENT"], required=True, help="Region to process (exactly one per invocation)")
    parser.add_argument("--mock-data", help="Path to mock JSON file (e.g. fuzzed.json) to use instead of live API")
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging")
    args = parser.parse_args()

    # Assigned before the try block so the except handler below can always log
    # the real failure, even if something raises before config or logging finish
    # setting up - logging.getLogger() itself never raises.
    logger = logging.getLogger("armor_main")
    try:
        # Logging is bootstrapped first (--debug's DEBUG, or INFO otherwise) so
        # ConfigProvider.load()'s own messages go through the structured JSON
        # pipeline instead of being dropped/unformatted before any handler exists.
        # Once config is loaded, the level is adjusted to settings.toml's
        # [system].log_level (still overridden by --debug either direction).
        log_path = base_path / "logs"
        bootstrap_level = "DEBUG" if args.debug else "INFO"
        setup_logging(log_path, region=args.region, level=bootstrap_level)

        region = args.region
        config = ConfigProvider()

        log_level = "DEBUG" if args.debug else config.system.log_level
        if log_level != bootstrap_level:
            logging.getLogger().setLevel(log_level)

        logger.info(f"Initializing ARMOR-III... (Log Level: {log_level})")

        set_region_context(region)
        run_id = uuid.uuid4().hex[:8]
        set_run_id(run_id)
        logger.info(f"--- Starting Processing for Region: {region} (Run ID: {run_id}) ---")

        state_file = QuarantineStateFile(config.get_state_path(region))
        approvals = ApprovalStore(state_file)
        approvals.load() # Load existing approvals
        audit = AuditLogger(config.audit_path(region))
        circuit = CircuitBreaker(max_actions=config.quarantine.circuit_breaker_threshold)

        # 2. Select Tenable Service (Mock vs Real)
        tenable_service = None

        if args.mock_data:
            logger.info(f"Using Mock Data Source: {args.mock_data}")
            from src.services.mock_tenable_service import MockTenableService
            mock_path = Path(args.mock_data)
            if not mock_path.exists():
                logger.error(f"Mock file not found: {mock_path}")
                sys.exit(1)
            tenable_service = MockTenableService(mock_path)
        else:
            logger.info("Connecting to Live Tenable API...")
            creds = config.get_tenable_creds(region)
            if not creds:
                logger.error(f"No credentials found for region {region}")
                raise ValueError (f"Missing credentials for region {region}")

            if not creds.get('url') or not creds.get('access_key') or not creds.get('secret_key'):
                missing = []
                if not creds.get('url'): missing.append('url')
                if not creds.get('access_key'): missing.append('access_key')
                if not creds.get('secret_key'): missing.append('secret_key')

                logger.error(f"Incomplete credentials for region {region}. Missing: {', '.join(missing)}")
                raise ValueError(f"Incomplete credentials for region {region}: missing {','.join(missing)}")

            tenable_service = TenableService(creds['url'], creds['access_key'], creds['secret_key'])

        # 3. AD Service (single forest - one generic service instance)
        ad_service = ADService(config_provider=config, region=region)

        # 4. Pipeline
        repository_id = config.get_repository_id(region)
        if not repository_id:
            logger.error(f"No repository_id configured for region {region}")
            raise ValueError(f"Missing repository_id for region {region}")

        pipeline = Pipeline(
            config=config,
            tenable=tenable_service,
            ad=ad_service,
            approvals=approvals,
            audit=audit,
            circuit_breaker=circuit,
            export_path=config.get_export_path(region),
            repository_id=repository_id,
            region=region
        )

        # 5. Execute (approvals are persisted immediately as they change during the run)
        result = pipeline.execute(region=region)

        if result.success:
            logger.info(f"Region {region} completed successfully. Assets Processed: {result.assets_processed}")
        else:
            logger.error(f"Region {region} did not complete cleanly: {result.reason}")

        logger.info("ARMOR-III Pipeline Finished.")

        if not result.success:
            # Exit non-zero so the scheduled task actually reports the failure.
            # A degraded run that exits 0 is indistinguishable from a clean one to
            # everything outside this process - which is how a half-working run
            # goes unnoticed for weeks.
            sys.exit(1)
            
    except Exception as e:
        logger.critical(f"Unhandled exception in main execution: {e}", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()
