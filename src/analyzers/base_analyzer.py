from abc import ABC, abstractmethod
from typing import Dict, List, Any

class BaseAnalyzer(ABC):
    """Base class for all vulnerability analyzers."""
    
    def __init__(self):
        self.results = []
    
    @abstractmethod
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Analyze a component for vulnerabilities.
        
        Args:
            component: Dictionary containing component information
            
        Returns:
            List of vulnerability findings
        """
        pass
    
    def _format_finding(self, 
                       vulnerability_id: str,
                       description: str,
                       severity: str,
                       details: Dict[str, Any]) -> Dict[str, Any]:
        """
        Format a vulnerability finding in a consistent way.
        
        Args:
            vulnerability_id: Unique identifier for the vulnerability
            description: Description of the vulnerability
            severity: Severity level of the vulnerability
            details: Additional details about the vulnerability
            
        Returns:
            Formatted vulnerability finding
        """
        return {
            'id': vulnerability_id,
            'description': description,
            'severity': severity,
            'details': details
        }
    
    def get_results(self) -> List[Dict[str, Any]]:
        """Get the analysis results."""
        return self.results
    
    def clear_results(self):
        """Clear the analysis results."""
        self.results = [] 