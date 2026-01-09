from typing import Dict, List, Any
import math

class RiskScorer:
    """Calculates risk scores for components based on vulnerability findings."""
    
    def __init__(self):
        # CVSS v3.1 severity weights
        self.cvss_weights = {
            'Critical': 1.0,
            'High': 0.8,
            'Medium': 0.5,
            'Low': 0.2,
            'Unknown': 0.1
        }
        
        # CWE severity weights
        self.cwe_weights = {
            'High': 0.8,
            'Medium': 0.5,
            'Low': 0.2,
            'Unknown': 0.1
        }
        
        # CAPEC severity weights
        self.capec_weights = {
            'High': 0.8,
            'Medium': 0.5,
            'Low': 0.2,
            'Unknown': 0.1
        }
    
    def calculate_component_risk(self, component: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate risk score for a component based on its vulnerabilities.
        
        Args:
            component: Dictionary containing component information and findings
            
        Returns:
            Dictionary containing risk score and details
        """
        # Initialize risk components
        cve_risk = self._calculate_cve_risk(component.get('cve_findings', []))
        cwe_risk = self._calculate_cwe_risk(component.get('cwe_findings', []))
        capec_risk = self._calculate_capec_risk(component.get('capec_findings', []))
        
        # Calculate overall risk score (weighted average)
        total_weight = 0.5 + 0.3 + 0.2  # CVE: 50%, CWE: 30%, CAPEC: 20%
        overall_risk = (
            (cve_risk['score'] * 0.5) +
            (cwe_risk['score'] * 0.3) +
            (capec_risk['score'] * 0.2)
        ) / total_weight
        
        # Determine risk level
        risk_level = self._get_risk_level(overall_risk)
        
        return {
            'overall_score': round(overall_risk, 2),
            'risk_level': risk_level,
            'components': {
                'cve': cve_risk,
                'cwe': cwe_risk,
                'capec': capec_risk
            }
        }
    
    def _calculate_cve_risk(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate risk score based on CVE findings."""
        if not findings:
            return {'score': 0.0, 'count': 0, 'details': []}
        
        total_score = 0.0
        details = []
        
        for finding in findings:
            severity = finding.get('severity', 'Unknown')
            weight = self.cvss_weights.get(severity, 0.1)
            total_score += weight
            
            details.append({
                'id': finding.get('id'),
                'severity': severity,
                'weight': weight
            })
        
        # Normalize score to 0-1 range
        normalized_score = min(total_score / len(findings), 1.0)
        
        return {
            'score': round(normalized_score, 2),
            'count': len(findings),
            'details': details
        }
    
    def _calculate_cwe_risk(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate risk score based on CWE findings."""
        if not findings:
            return {'score': 0.0, 'count': 0, 'details': []}
        
        total_score = 0.0
        details = []
        
        for finding in findings:
            severity = finding.get('severity', 'Unknown')
            weight = self.cwe_weights.get(severity, 0.1)
            total_score += weight
            
            details.append({
                'id': finding.get('id'),
                'severity': severity,
                'weight': weight
            })
        
        # Normalize score to 0-1 range
        normalized_score = min(total_score / len(findings), 1.0)
        
        return {
            'score': round(normalized_score, 2),
            'count': len(findings),
            'details': details
        }
    
    def _calculate_capec_risk(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate risk score based on CAPEC findings."""
        if not findings:
            return {'score': 0.0, 'count': 0, 'details': []}
        
        total_score = 0.0
        details = []
        
        for finding in findings:
            severity = finding.get('severity', 'Unknown')
            weight = self.capec_weights.get(severity, 0.1)
            total_score += weight
            
            details.append({
                'id': finding.get('id'),
                'severity': severity,
                'weight': weight
            })
        
        # Normalize score to 0-1 range
        normalized_score = min(total_score / len(findings), 1.0)
        
        return {
            'score': round(normalized_score, 2),
            'count': len(findings),
            'details': details
        }
    
    def _get_risk_level(self, score: float) -> str:
        """Determine risk level based on score."""
        if score >= 0.8:
            return 'Critical'
        elif score >= 0.6:
            return 'High'
        elif score >= 0.4:
            return 'Medium'
        elif score >= 0.2:
            return 'Low'
        else:
            return 'Minimal'

# Global risk scorer instance
risk_scorer = RiskScorer() 