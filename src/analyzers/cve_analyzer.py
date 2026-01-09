from typing import Dict, List, Any, Optional
from .base_analyzer import BaseAnalyzer
from ..core.api_client import api_client
from ..core.version_utils import version_utils
from ..core.config import config

class CVEAnalyzer(BaseAnalyzer):
    """Analyzer for CVE vulnerabilities using the NVD database."""
    
    def __init__(self):
        super().__init__()
        self.processed_cves = set()  # Track processed CVEs to avoid duplicates
    
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Analyze a component for CVE vulnerabilities.
        
        Args:
            component: Dictionary containing component information
            
        Returns:
            List of CVE findings
        """
        if not self._should_analyze_component(component):
            return []
        
        # Get component details
        name = component.get('name', '').lower()
        version = component.get('version', '')
        vendor = component.get('vendor', '').lower()
        
        # Perform both general and version-specific searches
        findings = []
        
        # Search by vendor + component name
        if vendor:
            findings.extend(self._search_cves(f"{vendor} {name}", version))
        
        # Search by component name only
        findings.extend(self._search_cves(name, version))
        
        # Search by component name + version
        if version:
            findings.extend(self._search_cves(f"{name} {version}", version))
        
        return findings
    
    def _should_analyze_component(self, component: Dict[str, Any]) -> bool:
        """Check if a component should be analyzed."""
        name = component.get('name', '').lower()
        return name not in config.skip_components
    
    def _search_cves(self, search_term: str, component_version: str) -> List[Dict[str, Any]]:
        """
        Search for CVEs using the NVD API.
        
        Args:
            search_term: Term to search for in the NVD database
            component_version: Version of the component to check
            
        Returns:
            List of matching CVE findings
        """
        findings = []
        
        try:
            # Search NVD API
            params = {
                'keywordSearch': search_term,
                'resultsPerPage': 20
            }
            response = api_client.get_nvd_data('search', params)
            
            if 'vulnerabilities' not in response:
                return findings
            
            # Process each CVE
            for vuln in response['vulnerabilities']:
                cve = vuln.get('cve', {})
                cve_id = cve.get('id')
                
                # Skip if already processed
                if cve_id in self.processed_cves:
                    continue
                
                # Check if version is affected
                if not self._is_version_affected(cve, component_version):
                    continue
                
                # Extract CVE details
                description = self._get_description(cve)
                severity = self._get_severity(cve)
                details = self._get_details(cve)
                
                # Add finding
                finding = self._format_finding(
                    vulnerability_id=cve_id,
                    description=description,
                    severity=severity,
                    details=details
                )
                findings.append(finding)
                self.processed_cves.add(cve_id)
                
        except Exception as e:
            print(f"Error searching CVEs: {str(e)}")
        
        return findings
    
    def _is_version_affected(self, cve: Dict[str, Any], component_version: str) -> bool:
        """Check if the component version is affected by the CVE."""
        if not component_version:
            return True  # If no version info, assume affected
        
        # Extract affected versions from CVE
        affected_versions = []
        for config in cve.get('configurations', []):
            for node in config.get('nodes', []):
                for cpe_match in node.get('cpeMatch', []):
                    version_start = cpe_match.get('versionStartIncluding')
                    version_end = cpe_match.get('versionEndIncluding')
                    if version_start and version_end:
                        affected_versions.append(f"{version_start} through {version_end}")
                    elif version_start:
                        affected_versions.append(f"{version_start} and later")
                    elif version_end:
                        affected_versions.append(f"{version_end} and earlier")
        
        # Check if version is affected
        return version_utils.is_version_affected(component_version, affected_versions)
    
    def _get_description(self, cve: Dict[str, Any]) -> str:
        """Extract description from CVE."""
        descriptions = cve.get('descriptions', [])
        for desc in descriptions:
            if desc.get('lang') == 'en':
                return desc.get('value', '')
        return ''
    
    def _get_severity(self, cve: Dict[str, Any]) -> str:
        """Extract severity from CVE."""
        metrics = cve.get('metrics', {})
        if 'cvssMetricV31' in metrics:
            return metrics['cvssMetricV31'][0].get('cvssData', {}).get('baseScore', 'Unknown')
        elif 'cvssMetricV2' in metrics:
            return metrics['cvssMetricV2'][0].get('cvssData', {}).get('baseScore', 'Unknown')
        return 'Unknown'
    
    def _get_details(self, cve: Dict[str, Any]) -> Dict[str, Any]:
        """Extract additional details from CVE."""
        return {
            'published': cve.get('published'),
            'last_modified': cve.get('lastModified'),
            'references': [ref.get('url') for ref in cve.get('references', [])],
            'weaknesses': [weak.get('description', [{}])[0].get('value') 
                          for weak in cve.get('weaknesses', [])]
        } 