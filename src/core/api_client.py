import requests
import time
from typing import Dict, Optional
import urllib3
from .config import config

# Disable SSL verification warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class APIClient:
    """Centralized API client for making requests to various vulnerability databases."""
    
    def __init__(self):
        self.last_request_time = 0
    
    def _make_request(self, url: str, headers: Optional[Dict] = None) -> Dict:
        """Make a request with rate limiting."""
        # Ensure minimum time between requests
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        if time_since_last < config.min_request_interval:
            time.sleep(config.min_request_interval - time_since_last)
        
        # Set default headers if none provided
        if headers is None:
            headers = {}
        
        # Add API keys to headers if available
        if 'nvd.nist.gov' in url and config.nvd_api_key:
            headers['NVD_API_KEY'] = config.nvd_api_key
        elif 'mitre.org' in url and config.mitre_api_key:
            headers['MITRE_API_KEY'] = config.mitre_api_key
        
        # Make the request
        response = requests.get(url, headers=headers, verify=False)
        self.last_request_time = time.time()
        
        # Handle rate limiting
        if response.status_code == 429:  # Too Many Requests
            print("\nRate limit hit, waiting 2 seconds...")
            time.sleep(2)
            return self._make_request(url, headers)
        
        response.raise_for_status()
        return response.json()
    
    def get_nvd_data(self, endpoint: str, params: Optional[Dict] = None) -> Dict:
        """Get data from NVD API."""
        url = f"{config.nvd_api_url}/{endpoint}"
        if params:
            query_string = '&'.join(f"{k}={v}" for k, v in params.items())
            url = f"{url}?{query_string}"
        return self._make_request(url)
    
    def get_mitre_cwe_data(self, cwe_id: str) -> Dict:
        """Get CWE data from MITRE API."""
        url = f"{config.mitre_cwe_url}/{cwe_id}"
        return self._make_request(url)
    
    def get_mitre_capec_data(self, capec_id: str) -> Dict:
        """Get CAPEC data from MITRE API."""
        url = f"{config.mitre_capec_url}/{capec_id}"
        return self._make_request(url)

# Global API client instance
api_client = APIClient() 