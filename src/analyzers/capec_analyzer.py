from typing import Dict, List, Any
from .base_analyzer import BaseAnalyzer
from ..core.api_client import api_client

class CAPECAnalyzer(BaseAnalyzer):
    """Analyzer for CAPEC attack patterns using the MITRE database."""
    
    def __init__(self):
        super().__init__()
        self.processed_capecs = set()  # Track processed CAPECs to avoid duplicates
    
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Analyze a component for CAPEC attack patterns.
        
        Args:
            component: Dictionary containing component information
            
        Returns:
            List of CAPEC findings
        """
        findings = []
        
        # Extract CAPEC IDs from component metadata
        capec_ids = self._extract_capec_ids(component)
        
        # Analyze each CAPEC
        for capec_id in capec_ids:
            if capec_id in self.processed_capecs:
                continue
                
            try:
                # Get CAPEC data from MITRE API
                capec_data = api_client.get_mitre_capec_data(capec_id)
                
                if not capec_data:
                    continue
                
                # Extract CAPEC details
                description = self._get_description(capec_data)
                severity = self._get_severity(capec_data)
                details = self._get_details(capec_data)
                
                # Add finding
                finding = self._format_finding(
                    vulnerability_id=capec_id,
                    description=description,
                    severity=severity,
                    details=details
                )
                findings.append(finding)
                self.processed_capecs.add(capec_id)
                
            except Exception as e:
                print(f"Error analyzing CAPEC {capec_id}: {str(e)}")
        
        return findings
    
    def _extract_capec_ids(self, component: Dict[str, Any]) -> List[str]:
        """Extract CAPEC IDs from component metadata."""
        capec_ids = []
        
        # Check for CAPEC IDs in component metadata
        if 'metadata' in component:
            metadata = component['metadata']
            if 'capec' in metadata:
                capec_ids.extend(metadata['capec'])
        
        # Check for CAPEC IDs in vulnerability findings
        if 'vulnerabilities' in component:
            for vuln in component['vulnerabilities']:
                if 'capec' in vuln:
                    capec_ids.extend(vuln['capec'])
        
        # Clean and validate CAPEC IDs
        return [capec_id.strip() for capec_id in capec_ids if capec_id.strip()]
    
    def _get_description(self, capec_data: Dict[str, Any]) -> str:
        """Extract description from CAPEC data."""
        return capec_data.get('description', '')
    
    def _get_severity(self, capec_data: Dict[str, Any]) -> str:
        """Extract severity from CAPEC data."""
        # CAPEC uses likelihood of attack and severity of technical impact
        likelihood = capec_data.get('likelihood_of_attack', 'Unknown')
        severity = capec_data.get('severity', 'Unknown')
        return f"Likelihood: {likelihood}, Severity: {severity}"
    
    def _get_details(self, capec_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract additional details from CAPEC data."""
        return {
            'name': capec_data.get('name'),
            'pattern_abstraction': capec_data.get('pattern_abstraction'),
            'status': capec_data.get('status'),
            'relationships': capec_data.get('relationships', []),
            'references': capec_data.get('references', []),
            'prerequisites': capec_data.get('prerequisites', []),
            'solutions': capec_data.get('solutions', []),
            'attack_execution_flow': capec_data.get('attack_execution_flow', []),
            'attack_prerequisites': capec_data.get('attack_prerequisites', []),
            'attack_skills': capec_data.get('attack_skills', []),
            'attack_resources': capec_data.get('attack_resources', [])
        } 