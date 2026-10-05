"""
Secure Configuration Manager & Setup Tool.

Combines functionality for:
1. Managing encrypted credentials (DPAPI + Fernet)
2. Interactive CLI setup for generating .enc files

Usage:
    # As a library:
    manager = SecureConfigManager(config_dir)
    creds = manager.get_credential("CON")

    # As a CLI tool:
    python src/config/secure_manager.py setup
    python src/config/secure_manager.py show
    python src/config/secure_manager.py delete
"""
import os
import json
import logging
import argparse
from pathlib import Path
from typing import Optional, Dict
from getpass import getpass

# Configure logging for CLI usage
logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger(__name__)

try:
    import win32crypt
    from cryptography.fernet import Fernet
except ImportError:
    # Not on Windows / pywin32 unavailable - module still imports cleanly, but any
    # code path that actually needs DPAPI will fail naturally when it tries to use it.
    pass


class SecureConfigManager:
    """
    Manages encrypted configuration retrieval using Windows DPAPI + Fernet.
    Also handles interactive setup/creation of these files.
    """
    
    SEPARATOR = b'|SEPARATOR|'
    
    def __init__(self, config_dir: Path):
        self.config_dir = config_dir
        self.user_identifier = self._get_user_identifier()
        
    def _get_user_identifier(self) -> str:
        identifier = os.environ.get('USERNAME', 'default').lower()
        if '\\' in identifier:
            identifier = identifier.split('\\')[-1]
        cleaned = ''.join(c for c in identifier if c.isalnum() or c == '.') 
        return cleaned or 'default'

    def _get_file_path(self, region: str) -> Path:
        filename = f"{region}_{self.user_identifier}.enc"
        return self.config_dir / filename

    def get_credential(self, region: str) -> Optional[Dict[str, str]]:
        """
        Decrypts and returns credentials for the specified region.
        Returns dict with keys: 'access_key', 'promise_key'.
        """
        config_path = self._get_file_path(region)
        
        if not config_path.exists():
            return None

        try:
            with open(config_path, 'rb') as f:
                combined_data = f.read()

            parts = combined_data.split(self.SEPARATOR)
            if len(parts) != 2:
                logger.error(f"Invalid encrypted file format: {config_path}")
                return None

            encrypted_key, encrypted_data = parts

            # 1. Decrypt Fernet Key with DPAPI
            try:
                # [1] is the data
                fernet_key = win32crypt.CryptUnprotectData(encrypted_key)[1]
            except Exception as e:
                logger.debug(f"DPAPI Decryption failed: {e}")
                return None

            # 2. Decrypt Payload with Fernet
            f_engine = Fernet(fernet_key)
            json_data = f_engine.decrypt(encrypted_data)
            
            return json.loads(json_data.decode('utf-8'))

        except Exception as e:
            logger.error(f"Failed to decrypt credentials for {region}: {e}", exc_info=True)
            return None

    def setup(self, region: str = None, access_key: str = None, secret_key: str = None):
        """Interactive setup of credentials (or non-interactive if args provided)."""
        print(f"\n=== SQuire/ARMOR Secure Setup ===")
        print(f"User: {self.user_identifier}")
        print(f"Directory: {self.config_dir}\n")

        # 1. Region
        if region:
            region = region.upper()
            if region not in ["CON", "EUR", "PAC", "ENT"]:
                 print(f"Error: Invalid region {region}")
                 return
            print(f"Using provided region: {region}")
        else:
            while True:
                region = input("Enter Region (CON/EUR/PAC/ENT): ").strip().upper()
                if region in ["CON", "EUR", "PAC", "ENT"]:
                    break
                print("Invalid region. Please enter CON, EUR, PAC, or ENT.")

        # 2. Credentials
        print(f"\nConfiguring credentials for {region}...")
        
        if access_key:
            print("Using provided access key.")
        else:
            access_key = getpass("Enter Tenable Access Key: ").strip()
            
        if secret_key:
            print("Using provided secret key.")
        else:
            secret_key = getpass("Enter Tenable Secret Key: ").strip()

        if not access_key or not secret_key:
            print("Error: Keys cannot be empty.")
            return

        # 3. Encrypt & Save
        data = {
            "access_key": access_key,
            "secret_key": secret_key, # Legacy name compat
            "region": region
        }
        
        try:
            self._save_encrypted(region, data)
            print(f"\n✓ Saved encrypted config to {self._get_file_path(region).name}")
        except Exception as e:
            print(f"\nError saving config: {e}")

    def _save_encrypted(self, region: str, data: Dict):
        """Encrypt and save data."""
        json_data = json.dumps(data).encode('utf-8')
        
        # Fernet
        fernet_key = Fernet.generate_key()
        encrypted_data = Fernet(fernet_key).encrypt(json_data)
        
        # DPAPI
        encrypted_key = win32crypt.CryptProtectData(
            fernet_key,
            f"ARMOR-{self.user_identifier}",
            None, None, None, 0
        )
        
        # Write
        config_path = self._get_file_path(region)
        self.config_dir.mkdir(parents=True, exist_ok=True)
        
        with open(config_path, 'wb') as f:
            f.write(encrypted_key + self.SEPARATOR + encrypted_data)

    def show(self):
        """Show existing configurations (masked)."""
        print(f"\nExisting configurations for {self.user_identifier}:")
        found = False
        for region in ["CON", "EUR", "PAC", "ENT"]:
            creds = self.get_credential(region)
            if creds:
                found = True
                print(f"  [{region}] Found")
                print(f"    Access Key: {'*' * 8} (masked)")
                print(f"    Secret Key: {'*' * 8} (masked)")
        
        if not found:
            print("  No configurations found.")

    def delete(self):
        """Delete configuration."""
        print(f"\nDelete configuration for {self.user_identifier}")
        region = input("Enter Region to delete (CON/EUR/PAC/ENT): ").strip().upper()
        
        path = self._get_file_path(region)
        if path.exists():
            path.unlink()
            print(f"Deleted {path.name}")
        else:
            print(f"No file found for {region}")


def main():
    parser = argparse.ArgumentParser(description="Secure Configuration Manager")
    parser.add_argument("action", choices=["setup", "show", "delete"], default="setup", nargs="?")
    
    # Optional arguments for non-interactive setup
    parser.add_argument("--region", help="Region (CON/EUR/PAC/ENT) for non-interactive setup")
    parser.add_argument("--access-key", help="Access key for non-interactive setup")
    parser.add_argument("--secret-key", help="Secret key (Secret key) for non-interactive setup")
    
    args = parser.parse_args()
    
    # Determine config dir relative to script location
    # src/config/secure_manager.py -> src/config -> src -> root -> enc
    root_path = Path(__file__).resolve().parent.parent.parent
    config_dir = root_path / "enc"
    
    manager = SecureConfigManager(config_dir)
    
    if args.action == "setup":
        manager.setup(region=args.region, access_key=args.access_key, secret_key=args.secret_key)
    elif args.action == "show":
        manager.show()
    elif args.action == "delete":
        manager.delete()

if __name__ == "__main__":
    main()
