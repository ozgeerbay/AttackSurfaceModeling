import os
from dotenv import load_dotenv
from typing import Optional

class Config:
    """Central configuration management for the application."""
    
    def __init__(self):
        # Try loading from api.env first, then fall back to .env
        if os.path.exists('api.env'):
            load_dotenv('api.env')
        else:
            load_dotenv()
        
        self.nvd_api_key = os.getenv('NVD_API_KEY')
        self.mitre_api_key = os.getenv('MITRE_API_KEY')
        
        # API endpoints
        self.nvd_api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.mitre_cwe_url = "https://cwe-api.mitre.org/api/v1/cwe/weakness"
        self.mitre_capec_url = "https://capec-api.mitre.org/api/v1/capec"
        
        # Rate limiting settings
        self.min_request_interval = 0.1  # 100ms between requests
        
        # Component filtering
        self.skip_components = {
            'apiset stub dll', 'windows runtime', 'msvcp140.dll', 'vcruntime140.dll',
            'vcruntime140_1.dll', 'ucrtbase.dll', 'kernel32.dll', 'user32.dll',
            'gdi32.dll', 'shell32.dll', 'ole32.dll', 'oleaut32.dll', 'advapi32.dll',
            'ws2_32.dll', 'wininet.dll', 'crypt32.dll', 'secur32.dll', 'bcrypt.dll',
            'ncrypt.dll', 'cryptui.dll', 'wintrust.dll', 'msvcrt.dll', 'ntdll.dll'
        }
        
        # Major vendors for DLL analysis
        self.major_vendors = {
            'microsoft', 'adobe', 'oracle', 'mozilla', 'google', 'apple'
        }
    
    def validate_api_keys(self) -> bool:
        """Validate that required API keys are present."""
        if not self.nvd_api_key:
            print("Warning: NVD API key not found. Please check api.env or .env file")
            return False
        return True

# Global configuration instance
config = Config() 