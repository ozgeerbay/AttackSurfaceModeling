from typing import Dict, List, Any
from .base_analyzer import BaseAnalyzer
from ..core.api_client import api_client

class CWEAnalyzer(BaseAnalyzer):
    """Analyzer for CWE weaknesses using the MITRE database."""
    
    def __init__(self):
        super().__init__()
        self.processed_cwes = set()  # Track processed CWEs to avoid duplicates
    
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Analyze a component for CWE weaknesses.
        
        Args:
            component: Dictionary containing component information
            
        Returns:
            List of CWE findings
        """
        findings = []
        
        # Extract CWE IDs from component metadata
        cwe_ids = self._extract_cwe_ids(component)
        
        # Analyze each CWE
        for cwe_id in cwe_ids:
            if cwe_id in self.processed_cwes:
                continue
                
            try:
                # Get CWE data from MITRE API
                cwe_data = api_client.get_mitre_cwe_data(cwe_id)
                
                if not cwe_data:
                    continue
                
                # Extract CWE details
                description = self._get_description(cwe_data)
                severity = self._get_severity(cwe_data)
                details = self._get_details(cwe_data)
                
                # Add finding
                finding = self._format_finding(
                    vulnerability_id=cwe_id,
                    description=description,
                    severity=severity,
                    details=details
                )
                findings.append(finding)
                self.processed_cwes.add(cwe_id)
                
            except Exception as e:
                print(f"Error analyzing CWE {cwe_id}: {str(e)}")
        
        return findings
    
    def _extract_cwe_ids(self, component: Dict[str, Any]) -> List[str]:
        """Extract CWE IDs from component metadata."""
        cwe_ids = []
        
        # Check for CWE IDs in component metadata
        if 'metadata' in component:
            metadata = component['metadata']
            if 'cwe' in metadata:
                cwe_ids.extend(metadata['cwe'])
        
        # Check for CWE IDs in vulnerability findings
        if 'vulnerabilities' in component:
            for vuln in component['vulnerabilities']:
                if 'cwe' in vuln:
                    cwe_ids.extend(vuln['cwe'])
        
        # Clean and validate CWE IDs
        return [cwe_id.strip() for cwe_id in cwe_ids if cwe_id.strip()]
    
    def _get_description(self, cwe_data: Dict[str, Any]) -> str:
        """Extract description from CWE data."""
        return cwe_data.get('description', '')
    
    def _get_severity(self, cwe_data: Dict[str, Any]) -> str:
        """Extract severity from CWE data."""
        # CWE doesn't have direct severity, use likelihood and impact
        likelihood = cwe_data.get('likelihood', 'Unknown')
        impact = cwe_data.get('impact', 'Unknown')
        return f"Likelihood: {likelihood}, Impact: {impact}"
    
    def _get_details(self, cwe_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract additional details from CWE data."""
        return {
            'name': cwe_data.get('name'),
            'abstraction': cwe_data.get('abstraction'),
            'status': cwe_data.get('status'),
            'relationships': cwe_data.get('relationships', []),
            'references': cwe_data.get('references', []),
            'modes_of_introduction': cwe_data.get('modes_of_introduction', []),
            'common_consequences': cwe_data.get('common_consequences', [])
        } 