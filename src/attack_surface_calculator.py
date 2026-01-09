"""
Attack Surface Score Calculator
Calculates mathematical metric scores for attack surface analysis.
"""
from typing import List, Dict, Any
import math


class AttackSurfaceCalculator:
    """Calculate attack surface scores based on CVE, CWE, and CAPEC findings."""

    def __init__(self) -> None:
        self.risk_levels = {
            'Low': (0.0, 3.9),
            'Medium': (4.0, 6.9),
            'High': (7.0, 8.9),
            'Critical': (9.0, 10.0)
        }

    def calculate_attack_surface_score(self, analysis_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate overall attack surface score from analysis results.

        Expects a list of component dicts (as produced by analyze command).
        """
        if not analysis_results:
            return {'total_score': 0.0, 'risk_level': 'Low', 'component_breakdown': [], 'total_components': 0}

        total_score = 0.0
        component_breakdown: List[Dict[str, Any]] = []

        for component in analysis_results:
            component_score = self._calculate_component_score(component)
            total_score += component_score

            component_breakdown.append({
                'name': component.get('name', 'Unknown'),
                'version': component.get('version', 'Unknown'),
                'score': round(component_score, 2),
                'risk_level': self._categorize_risk(component_score)
            })

        average_score = total_score / max(len(analysis_results), 1)

        return {
            'total_score': round(average_score, 2),
            'risk_level': self._categorize_risk(average_score),
            'component_breakdown': component_breakdown,
            'total_components': len(analysis_results)
        }

    def _calculate_component_score(self, component: Dict[str, Any]) -> float:
        """Calculate normalized score for a single component (0-10 scale)."""
        cve_scores: List[float] = []
        cwe_terms: List[float] = []
        capec_terms: List[float] = []

        # CVE findings (prefer cvss_score if available)
        cve_findings = component.get('cve_findings', []) or component.get('findings', []) or []
        for finding in cve_findings:
            vulnerability_id = finding.get('vulnerability_id', '')
            if isinstance(vulnerability_id, str) and vulnerability_id.startswith('CVE'):
                score = self._get_normalized_score(finding)
                cve_scores.append(score)


        # CWE findings - use severity from findings, aggregate with frequency saturation and linkage weight
        cwe_findings = component.get('cwe_findings', []) or []
        cwe_freq: Dict[str, int] = {}
        cwe_best_finding: Dict[str, Dict[str, Any]] = {}
        for finding in cwe_findings:
            cwe_id = str(finding.get('vulnerability_id', '')).replace('CWE-', '')
            if not cwe_id:
                continue
            cwe_freq[cwe_id] = cwe_freq.get(cwe_id, 0) + 1
            # keep the finding (latest wins) to evaluate severity mapping
            cwe_best_finding[cwe_id] = finding

        for cwe_id, freq in cwe_freq.items():
            base = self._get_cwe_score(cwe_best_finding[cwe_id])  # 0-10
            weight_freq = self._saturation(freq, k=0.6)           # 0-1
            term = min(base * weight_freq, 10.0)
            cwe_terms.append(term)

        # CAPEC findings - severity based base, frequency saturation, linkage by # of CWEs present
        capec_findings = component.get('capec_findings', []) or []
        capec_freq: Dict[str, int] = {}
        capec_best_finding: Dict[str, Dict[str, Any]] = {}
        for finding in capec_findings:
            capec_id = str(finding.get('vulnerability_id', '')).replace('CAPEC-', '')
            if not capec_id:
                continue
            capec_freq[capec_id] = capec_freq.get(capec_id, 0) + 1
            capec_best_finding[capec_id] = finding

        for capec_id, freq in capec_freq.items():
            base = self._get_capec_score(capec_best_finding[capec_id])  # 0-10
            weight_freq = self._saturation(freq, k=0.6)                  # 0-1
            term = min(base * weight_freq, 10.0)
            capec_terms.append(term)

        # Calculate weighted average: CVE 40%, CWE 30%, CAPEC 30%
        cve_avg = sum(cve_scores) / len(cve_scores) if cve_scores else 0.0
        cwe_avg = sum(cwe_terms) / len(cwe_terms) if cwe_terms else 0.0
        capec_avg = sum(capec_terms) / len(capec_terms) if capec_terms else 0.0

        weighted_sum = 0.0
        total_weight = 0.0
        if cve_scores:
            weighted_sum += cve_avg * 0.4
            total_weight += 0.4
        if cwe_terms:
            weighted_sum += cwe_avg * 0.3
            total_weight += 0.3
        if capec_terms:
            weighted_sum += capec_avg * 0.3
            total_weight += 0.3

        if total_weight == 0.0:
            return 0.0
        return weighted_sum / total_weight

    def _saturation(self, n: int, k: float = 0.6) -> float:
        """Saturating function 1 - exp(-k*n) to reward frequency with diminishing returns."""
        try:
            if n <= 0:
                return 0.0
            return 1.0 - math.exp(-k * float(n))
        except Exception:
            return 0.0

    def _get_normalized_score(self, finding: Dict[str, Any]) -> float:
        """Get normalized score (0-10) from a finding using cvss_score if present; else fallback."""
        cvss_score = finding.get('details', {}).get('cvss_score', finding.get('cvss_score', 'Unknown'))
        if cvss_score != 'Unknown' and cvss_score is not None:
            try:
                return float(cvss_score)
            except (ValueError, TypeError):
                pass
        # Fallback CVE default score when no CVSS
        return 5.0

    def _get_cwe_score(self, finding: Dict[str, Any]) -> float:
        """Get normalized score (0-10) for CWE based on severity."""
        severity = (finding.get('severity') or 'Unknown').lower()
        cwe_scores = {
            'critical': 9.0,
            'high': 7.0,
            'medium': 5.0,
            'low': 3.0,
            'unknown': 4.0
        }
        for level, score in cwe_scores.items():
            if level in severity:
                return score
        return 4.0

    def _get_capec_score(self, finding: Dict[str, Any]) -> float:
        """Get normalized score (0-10) for CAPEC based on likelihood and severity."""
        # Example severity format: "Likelihood: High, Severity: High"
        severity_text = (finding.get('severity') or 'Unknown').lower()
        # Map combinations to scores (coarse mapping)
        combos = [
            ('high', 'high', 9.5),
            ('high', 'medium', 8.0),
            ('high', 'low', 6.5),
            ('medium', 'high', 7.5),
            ('medium', 'medium', 6.0),
            ('medium', 'low', 4.5),
            ('low', 'high', 5.5),
            ('low', 'medium', 4.0),
            ('low', 'low', 2.5),
        ]
        for like, sev, score in combos:
            if like in severity_text and sev in severity_text:
                return score
        return 5.0

    def _categorize_risk(self, score: float) -> str:
        """Categorize score into risk level."""
        for level, (min_score, max_score) in self.risk_levels.items():
            if min_score <= score <= max_score:
                return level
        return 'Unknown'





