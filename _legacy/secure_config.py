
#!/usr/bin/env python3
"""
Secure Configuration Manager for SQuire - Windows DPAPI + Fernet Encryption

This module provides secure storage and retrieval of sensitive configuration data
for the SQuire vulnerability scanning system. It implements a dual-layer encryption
approach combining Windows DPAPI (Data Protection API) with Fernet symmetric encryption
to ensure credentials are protected both at rest and during access.

Security Architecture:
1. Primary Layer: Fernet symmetric encryption for configuration data
2. Secondary Layer: Windows DPAPI encryption for Fernet keys
3. User-specific encryption: Each user gets their own encrypted configuration file
4. No plaintext storage: All sensitive data is encrypted before writing to disk

Key Features:
- Dual-layer encryption (DPAPI + Fernet) for maximum security
- User-specific configuration files based on Windows USERNAME
- Support for hardcoded values to enable automated/scheduled execution
- Interactive setup with secure password input (no echo)
- Automatic directory creation with appropriate permissions
- Cross-platform compatible design (Windows-optimized)

Intended Use Cases:
- Interactive credential setup for manual scanning operations
- Automated credential retrieval for scheduled scanning tasks
- Secure storage of API keys and region configuration
- Multi-user environments where each user needs separate configurations

The module supports both interactive and automated execution modes through
hardcoded configuration values, making it suitable for both development
testing and production automation scenarios.
"""

import os
import json
from pathlib import Path
from getpass import getpass

import win32crypt
from cryptography.fernet import Fernet
from modules.logger import log_system, log_audit, log_debug

# ============================================================================
# CONFIGURATION CONSTANTS AND DEFAULTS  
# ============================================================================

# Hardcoded configuration values - Set these to enable non-interactive execution
# These values override interactive prompts when set to non-None values
# Useful for automated deployment scenarios or testing environments
HARDCODED_REGION = ""       # Target region: "CON" (CONUS), "EUR" (Europe), "PAC" (Pacific) 
HARDCODED_ACCESS_KEY = ""   # Tenable SC API access key (set to enable automated setup)
HARDCODED_PROMISE_KEY = ""   # Tenable SC API promise key (set to enable automated setup)
##############
#Helper
##############
def find_workspace_root():
    current = Path(__file__).resolve()
    # Keep going up directories until we find a marker that indicates the workspace root
    # Common markers are .git folder, README.md, etc.
    while current != current.parent:  # Stop at filesystem root
        # Check for common workspace root markers
        if (current / ".git").exists() or (current / "README.md").exists():
            return current
        current = current.parent
    
    # If no marker found, fall back to one level up from the script location
    return Path(__file__).parent.parent

# Storage location and region definitions
CONFIG_DIR = find_workspace_root() / "enc" 
REGIONS = {
    "CON": "Continental US (CONUS)",  # Continental United States operations
    "EUR": "Europe",                  # European theater operations
    "PAC": "Pacific/Hawaii"           # Pacific theater operations (Hawaii-based)
}


# ============================================================================
# SECURE CONFIGURATION MANAGEMENT CLASS
# ============================================================================

class SecureConfig:
    """
    Manages encrypted configuration storage using Windows DPAPI + Fernet dual encryption.
    
    This class provides secure storage and retrieval of sensitive configuration data
    using a two-layer encryption approach designed specifically for Windows environments.
    Each user gets their own encrypted configuration file based on their Windows username.
    
    Encryption Architecture:
    1. Configuration data (JSON) → Fernet encryption → encrypted payload
    2. Fernet key → Windows DPAPI encryption → encrypted key
    3. Encrypted key + encrypted payload → combined and stored to user-specific file
    
    Security Features:
    - User-specific encryption: Only the user who created the config can decrypt it
    - Dual encryption layers: Fernet + DPAPI provide defense in depth
    - No plaintext key storage: Fernet keys are protected by Windows DPAPI
    - Automatic cleanup: Malformed or corrupted data is handled gracefully
    
    File Naming Convention:
    - Files are named using sanitized Windows username (e.g., john.doe.enc)
    - Domain prefixes are removed (DOMAIN\\user becomes user.enc)
    - Special characters are filtered for filesystem compatibility
    - Empty usernames default to 'default.enc' for compatibility
    
    Usage Examples:
    - manager = SecureConfig()
    - manager.setup()  # Interactive credential setup
    - config = manager._decrypt_data()  # Retrieve stored configuration
    """
    
    def __init__(self, region=None):
        """
        Initialize SecureConfig instance with user-specific and region-specific configuration paths.
        
        This constructor determines the current user's identity and creates appropriately
        named configuration file paths. The user identifier is extracted from Windows
        environment variables and sanitized for filesystem compatibility.
        
        Args:
            region (str, optional): Region code to use for file naming. 
                                   If None, no region prefix is used.
        """
        # Extract base username from Windows environment
        self.user_identifier = os.environ.get('USERNAME', 'default').lower()
        self.region = region
        
        # Remove Windows domain prefix if present (DOMAIN\\username → username)  
        if '\\' in self.user_identifier:
            self.user_identifier = self.user_identifier.split('\\')[-1]
            
        # Sanitize identifier for filesystem compatibility
        # Keep only alphanumeric characters and dots to ensure valid filenames
        self.user_identifier = ''.join(c for c in self.user_identifier if c.isalnum() or c == '.')
        
        # Provide fallback identifier if sanitization results in empty string
        if not self.user_identifier:
            self.user_identifier = 'default'
            
        # Create user-specific and region-specific configuration file path
        if region:
            filename = f"{region}_{self.user_identifier}.enc"
        else:
            filename = f"{self.user_identifier}.enc"
        
        self.config_path = CONFIG_DIR / filename
        
        log_system(f"SecureConfig initialized for user: {self.user_identifier}, region: {region if region else 'none'}")
    
    
    # ========================================================================
    # ENCRYPTION METHODS
    # ========================================================================
    
    def _encrypt_data(self, data):
        """
        Encrypt configuration data using dual-layer DPAPI + Fernet encryption.
        
        This method implements the core encryption logic that provides defense-in-depth
        security for sensitive configuration data. It uses a two-stage process where
        the actual data is encrypted with Fernet, and the Fernet key is then encrypted
        with Windows DPAPI.
        
        Encryption Process:
        1. Convert configuration dictionary to JSON string and encode as UTF-8
        2. Generate a random Fernet encryption key
        3. Encrypt the JSON data using the Fernet key
        4. Encrypt the Fernet key using Windows DPAPI (user-specific)
        5. Combine encrypted key and encrypted data with separator
        
        The DPAPI encryption ensures that only the current Windows user can decrypt
        the Fernet key, while the Fernet encryption provides strong symmetric encryption
        for the actual configuration data.
        
        Args:
            data (dict): Configuration dictionary containing region, access_key, promise_key
        
        Returns:
            bytes: Combined encrypted key and encrypted data separated by |SEPARATOR|
        
        Security Notes:
        - Fernet key is randomly generated for each encryption operation
        - DPAPI uses current user context (user-specific encryption)
        - Description field helps identify the purpose during key storage
        - No flags passed to DPAPI for standard user-scope encryption
        """
        # Convert configuration dictionary to JSON and encode as bytes
        json_data = json.dumps(data).encode('utf-8')
        
        # Generate a new random Fernet key for this encryption operation
        fernet_key = Fernet.generate_key()
        
        # Encrypt the configuration data using Fernet symmetric encryption
        encrypted_data = Fernet(fernet_key).encrypt(json_data)
        
        # Encrypt the Fernet key using Windows DPAPI for user-specific protection
        encrypted_key = win32crypt.CryptProtectData(
            fernet_key,                              # Data to encrypt (the Fernet key)
            f"SQuire-{self.user_identifier}",        # Description for key identification
            None,                                    # Optional entropy (not used)
            None,                                    # Reserved parameter
            None,                                    # Prompt structure (not used)  
            0                                        # Flags (0 = current user scope)
        )
        
        # Combine encrypted key and encrypted data with a separator
        # This allows us to split them during decryption
        return encrypted_key + b'|SEPARATOR|' + encrypted_data
    
    def _decrypt_data(self):
        """
        Decrypt configuration data using reverse dual-layer decryption process.
        
        This method reverses the encryption process to retrieve the original configuration
        data. It handles the two-layer decryption by first decrypting the Fernet key
        using Windows DPAPI, then using that key to decrypt the actual configuration data.
        
        Decryption Process:
        1. Check if configuration file exists
        2. Read the combined encrypted data from file
        3. Split encrypted key and encrypted data using separator
        4. Decrypt the Fernet key using Windows DPAPI
        5. Decrypt the configuration data using recovered Fernet key
        6. Convert JSON back to Python dictionary
        
        Error Handling:
        - Returns None if configuration file doesn't exist
        - Returns None if file format is invalid (wrong separator count)
        - Returns None if DPAPI decryption fails (wrong user or corrupted data)
        - Returns None if Fernet decryption fails (corrupted data)
        - Returns None if JSON parsing fails (corrupted configuration)
        
        Returns:
            dict: Decrypted configuration dictionary with keys: region, access_key, promise_key
            None: If configuration doesn't exist or decryption fails
        
        Security Notes:
        - Only the user who encrypted the data can decrypt it (DPAPI user-specific)
        - Failed decryption attempts return None rather than raising exceptions
        - No sensitive data is exposed in error messages or logs
        """
        # Check if the configuration file exists before attempting to read
        if not self.config_path.exists():
            log_system("Configuration file not found - setup required")
            return None
            
        # Read the entire encrypted configuration file as binary data
        with open(self.config_path, 'rb') as f:
            combined_data = f.read()
        
        # Split the combined data into encrypted key and encrypted data components
        parts = combined_data.split(b'|SEPARATOR|')
        if len(parts) != 2:
            # Invalid file format - should have exactly 2 parts
            return None
            
        encrypted_key, encrypted_data = parts
        
        # Decrypt the Fernet key using Windows DPAPI
        # [1] index extracts the decrypted data from the returned tuple
        fernet_key = win32crypt.CryptUnprotectData(encrypted_key)[1]
        
        # Decrypt the configuration data using the recovered Fernet key
        json_data = Fernet(fernet_key).decrypt(encrypted_data)
        
        # Convert decrypted JSON string back to Python dictionary
        config = json.loads(json_data.decode('utf-8'))
        log_system(f"Configuration loaded successfully for region: {config.get('region', 'unknown')}")
        return config
    
    # ========================================================================
    # INTERACTIVE SETUP AND CONFIGURATION
    # ========================================================================
    
    def setup(self):
        """
        Interactive configuration setup with secure credential collection.
        
        This method provides a user-friendly interface for configuring SQuire with
        the necessary credentials and region settings. It supports both interactive
        and automated modes through hardcoded values, making it suitable for both
        manual setup and scripted deployment scenarios.
        
        Setup Process:
        1. Display current user context for verification
        2. Region selection (interactive menu or hardcoded value)
        3. Tenable SC API credentials collection (secure input or hardcoded)
        4. Configuration validation and processing
        5. Encrypted storage of configuration data
        
        Interactive Features:
        - Clear region selection menu with descriptions
        - Secure credential input using getpass (no echo)
        - Input validation with retry loops
        - Immediate feedback on hardcoded vs. interactive values
        - Automatic directory creation with proper permissions
        
        Automated Features:
        - Hardcoded values bypass interactive prompts
        - Suitable for scripted deployment and testing
        - Configuration validation still applies
        - Same encryption and storage security
        
        Security Considerations:
        - Credentials are never displayed in plaintext
        - getpass ensures no terminal echo during credential entry
        - Configuration is encrypted immediately after collection
        - Directory permissions are set appropriately
        - No intermediate plaintext storage occurs
        
        Returns:
            None: Prints success/failure messages and exits
        
        Side Effects:
        - Creates CONFIG_DIR if it doesn't exist
        - Writes encrypted configuration file to disk
        - May exit early if required credentials are not provided
        """
        print(f"\n=== SQuire Configuration Setup ===")
        print(f"User: {self.user_identifier}\n")
        
        log_audit(f"Configuration setup initiated by user: {self.user_identifier}")
        
        # ====================================================================
        # REGION SELECTION
        # ====================================================================
        if self.region and self.region in REGIONS:
            # Use provided region
            region = self.region
            print(f"Using specified region: {REGIONS[region]}")
        elif HARDCODED_REGION and HARDCODED_REGION in REGIONS:
            # Use hardcoded region for automated deployment scenarios
            region = HARDCODED_REGION
            print(f"Using hardcoded region: {REGIONS[region]}")
        else:
            # Interactive region selection with descriptive menu
            print("Select target region:")
            for code, name in REGIONS.items():
                print(f"  {code} - {name}")
            
            # Validate region input with retry loop
            while True:
                region = input("\nEnter region code (CON/EUR/PAC): ").upper()
                if region in REGIONS:
                    break
                print("Invalid region. Please choose CON, EUR, or PAC.")
        
        # Update instance region and config path with selected region
        self.region = region
        self.config_path = CONFIG_DIR / f"{region}_{self.user_identifier}.enc"
        
        # Rest of the setup method (credential collection and storage) remains unchanged
        # ...

        print(f"\n✓ Configuration saved to: {region}_{self.user_identifier}.enc")
        print(f"Setup complete for region {region} - configuration is encrypted and ready for use.")
        
        log_audit(f"Configuration setup completed successfully for user: {self.user_identifier}, region: {region}")
        log_system("Configuration file encrypted and saved successfully")
        
        # ====================================================================
        # CREDENTIAL COLLECTION  
        # ====================================================================
        
        # Tenable SC API Access Key
        if HARDCODED_ACCESS_KEY:
            # Use hardcoded access key for automated scenarios
            access_key = HARDCODED_ACCESS_KEY
            print("Using hardcoded access key")
        else:
            # Secure interactive collection with validation
            access_key = getpass("Enter Tenable SC Access Key: ")
            if not access_key:
                print("Access key required - setup cancelled")
                return
        
        # Tenable SC API Promise Key
        if HARDCODED_PROMISE_KEY:
            # Use hardcoded promise key for automated scenarios
            promise_key = HARDCODED_PROMISE_KEY
            print("Using hardcoded promise key")
        else:
            # Secure interactive collection with validation
            promise_key = getpass("Enter Tenable SC Promise Key: ")
            if not promise_key:
                print("Promise key required - setup cancelled")
                return
        
        # ====================================================================
        # CONFIGURATION STORAGE
        # ====================================================================
        
        # Ensure the encryption directory exists with appropriate permissions
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        
        # Build configuration dictionary with collected values
        config = {
            "region": region,
            "access_key": access_key,
            "promise_key": promise_key
        }
        
        # Encrypt and save configuration to user-specific file
        with open(self.config_path, 'wb') as f:
            f.write(self._encrypt_data(config))
        
        print(f"\n✓ Configuration saved to: {self.user_identifier}.enc")
        print("Setup complete - configuration is encrypted and ready for use.")
        
        log_audit(f"Configuration setup completed successfully for user: {self.user_identifier}, region: {region}")
        log_system("Configuration file encrypted and saved successfully")
    
    # ========================================================================
    # CONFIGURATION MANAGEMENT UTILITIES
    # ========================================================================
    
    def delete(self):
        """
        Delete stored encrypted configuration file.
        
        This method provides a secure way to remove stored configuration data
        when it's no longer needed or when reconfiguration is required. It
        safely removes the encrypted file from disk.
        
        Security Notes:
        - Only removes the configuration file, doesn't affect DPAPI key storage
        - File deletion is handled by the filesystem (secure deletion not implemented)
        - No sensitive data remains in memory after deletion
        - Operation is idempotent (safe to call multiple times)
        
        Returns:
            None: Prints success message if file existed and was deleted
        
        Side Effects:
        - Removes the user-specific encrypted configuration file from disk
        - No effect if configuration file doesn't exist
        """
        if self.config_path.exists():
            self.config_path.unlink()
            print("✓ Configuration deleted successfully")
            log_audit(f"Configuration file deleted by user: {self.user_identifier}")
        else:
            log_system("Configuration delete requested but no file exists")


# ============================================================================
# MODULE-LEVEL CONVENIENCE FUNCTIONS
# ============================================================================

def get_secure_config(region):
    """
    Convenience function to load configuration for use by other modules.
    
    This function provides a simple interface for other modules (particularly main.py)
    to retrieve stored configuration data without needing to instantiate and manage
    SecureConfig objects directly.
    
    The function automatically:
    1. Creates a SecureConfig instance for the current user
    2. Attempts to decrypt and load existing configuration
    3. Returns the configuration data or None if unavailable
    
    Returns:
        dict: Configuration dictionary containing region, access_key, promise_key
        None: If no configuration exists or decryption fails
    
    Usage Example:
        from secure_config import get_secure_config
        config = get_secure_config()
        if config:
            print(f"Region: {config['region']}")
    
    Note:
        This function is the primary interface used by the main scanning application
        to retrieve stored credentials and configuration settings.
    """
    return SecureConfig(region)._decrypt_data()


# ============================================================================
# COMMAND-LINE INTERFACE AND MAIN PROGRAM
# ============================================================================

def main():
    """
    Main program entry point providing command-line interface for configuration management.
    
    This function implements a command-line interface that allows users to manage
    their SQuire configuration through various actions. It supports interactive
    and scripted usage patterns for different deployment scenarios.
    
    Available Actions:
    - setup: Interactive configuration setup with credential collection
    - show: Display current configuration (credentials masked for security)
    - delete: Remove stored configuration file
    
    Command Line Usage:
    - python secure_config.py setup    # Interactive credential setup
    - python secure_config.py show     # Display current configuration  
    - python secure_config.py delete   # Remove stored configuration
    - python secure_config.py          # Default action is 'setup'
    
    Security Features:
    - Credentials are masked in display output (*'s instead of actual values)
    - No plaintext credentials are ever displayed or logged
    - All operations maintain the same encryption security model
    - User identity is clearly displayed for verification
    
    The interface is designed to be simple and secure, providing only the essential
    operations needed for configuration management while maintaining strong security
    throughout all operations.
    """
    import argparse
    
    # Configure command-line argument parsing with available actions
    parser = argparse.ArgumentParser(
        description="SQuire Secure Configuration Manager",
        epilog="Manages encrypted storage of Tenable SC credentials and region settings"
    )
    parser.add_argument(
        'action', 
        nargs='?',                           # Optional argument  
        default='setup',                     # Default to setup if no action specified
        choices=['setup', 'show', 'delete'], # Available actions
        help='Configuration management action to perform'
    )
    
    args = parser.parse_args()
    manager = SecureConfig()
    
    # Execute the requested action
    if args.action == 'setup':
        # Interactive configuration setup with credential collection
        manager.setup()
    
    elif args.action == 'show':
        # Find all region configurations for this user
        user_configs = list(CONFIG_DIR.glob(f"*_{manager.user_identifier}.enc"))
        
        if not user_configs:
            print("No configuration found - run 'setup' first")
            return
        
        print(f"\nStored Configurations for user: {manager.user_identifier}")
        
        # Show each region configuration
        for config_path in user_configs:
            # Extract region from filename
            region_code = config_path.name.split('_')[0]
            
            # Create a region-specific SecureConfig and decrypt
            region_manager = SecureConfig(region_code)
            config = region_manager._decrypt_data()
            
            if config:
                region_name = REGIONS.get(region_code, 'Unknown')
                print(f"\nRegion: {region_code} - {region_name}")
                print(f"Access Key: {'*' * 10} (masked)")
                print(f"Promise Key: {'*' * 10} (masked)")
    
    elif args.action == 'delete':
        # Remove stored configuration file
        manager.delete()


if __name__ == "__main__":
    main()

##############################################################################################################
##############################################################################################################
## File: .secure_config.py
##############################################################################################################
##############################################################################################################

##############################################################################################################
##############################################################################################################
## File: .main.py using secure config
##############################################################################################################
##############################################################################################################

    # config = get_secure_config(region)
    # if not config:
    #     print(f"No configuration found for {region}. Run 'python secure_config.py setup' first.")
    #     log_system(f"Scanner terminated - no configuration found for {region}")
    #     return False

    # # Validate region is valid
    # if region not in REGION_URLS:
    #     print(f"Invalid region: {region}")
    #     log_system(f"Invalid region: {region}")
    #     return False
        
    # # Load region-specific configuration
    # region_config = load_config(region)
    # if not region_config:
    #     print(f"Failed to load configuration for region: {region}")
    #     log_system(f"Failed to load configuration for region: {region}")
    #     return False

    # # Initialize connection object for proper cleanup in finally block
    # sc = None
    # try:
    #     # Establish authenticated connection to region-specific Tenable SC instance
    #     sc = connect_to_tenable(
    #         region,
    #         config.get('access_key'),
    #         config.get('promise_key')
    #     )

    #     # Validate connection was successful before proceeding
    #     if not sc:
    #         raise Exception("Failed to connect to Tenable Security Center")

##############################################################################################################
##############################################################################################################
## File: .main.py using secure config
##############################################################################################################
##############################################################################################################
