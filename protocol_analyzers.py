"""
CCIE-Level Protocol Analysis Module
Deep-dive analysis for Port-Channel, STP, HSRP/VRRP/VARP, VLANs, 
Multicast, SNMP, NetFlow, UDLD
"""

import logging
import re
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime
from rich.console import Console
from rich.table import Table

console = Console()

# ============================================================================
# PORT-CHANNEL/LAG Analysis
# ============================================================================

@dataclass
class PortChannelMember:
    """Individual port-channel member status"""
    interface: str
    status: str  # up, down
    flags: List[str]  # D (down), X (excluded), S (suspended), H (hot-standby)
    load_balancing_index: int


@dataclass
class PortChannelHealth:
    """Port-Channel health metrics"""
    name: str
    protocol: str  # LACP, PAgP, Static
    status: str
    member_count: int
    active_member_count: int
    suspended_member_count: int
    members: List[PortChannelMember]
    health_percentage: float
    issues: List[str]
    recommendations: List[str]


class PortChannelAnalyzer:
    """CCIE-level Port-Channel/LAG analysis"""
    
    def __init__(self, hostname: str, conn):
        self.hostname = hostname
        self.conn = conn
        logging.info(f"Initialized PortChannelAnalyzer for {hostname}")
    
    def analyze(self) -> Dict[str, Any]:
        """Comprehensive Port-Channel analysis"""
        try:
            console.print("[cyan]Analyzing Port-Channels/LAGs...[/cyan]")
            
            # Get Port-Channel summary
            pc_summary = self.conn.send_command("show port-channel summary").result
            
            # Parse Port-Channels
            port_channels = self._parse_port_channel_summary(pc_summary)
            
            health_status = []
            issues_found = []
            
            for pc_name, members in port_channels.items():
                active_count = sum(1 for m in members if m['status'] == 'up')
                total_count = len(members)
                health_pct = (active_count / total_count * 100) if total_count > 0 else 0
                
                # Detect issues
                pc_issues = self._identify_port_channel_issues(
                    pc_name, members, health_pct
                )
                issues_found.extend(pc_issues)
                
                health_status.append({
                    "name": pc_name,
                    "total_members": total_count,
                    "active_members": active_count,
                    "health_percentage": round(health_pct, 2),
                    "members": members,
                    "issues": pc_issues
                })
            
            return {
                "port_channels": health_status,
                "total_bundled": len(port_channels),
                "total_members": sum(pc['total_members'] for pc in health_status),
                "active_members": sum(pc['active_members'] for pc in health_status),
                "issues_detected": len(issues_found),
                "issues": issues_found,
                "recommendations": self._generate_recommendations(health_status)
            }
            
        except Exception as e:
            console.print(f"[red]Port-Channel analysis error: {e}[/red]")
            logging.error(f"Port-Channel analysis failed: {e}")
            return {}
    
    def _parse_port_channel_summary(self, output: str) -> Dict[str, List[Dict]]:
        """Parse 'show port-channel summary' output"""
        port_channels = {}
        
        lines = output.split('\n')
        for line in lines:
            # Match Port-Channel entries
            # Ex: "1    Po1(SU)        Eth      LACP      Eth1/33(P)"
            match = re.match(r'^(\d+)\s+(Po\d+)\((.*?)\)\s+(\w+)\s+(\w+)\s+(.*?)$', line.strip())
            if match:
                pc_id = match.group(2)
                port_list = match.group(6).split()
                
                members = []
                for port in port_list:
                    # Parse member status
                    s_index = len(members)
                    members.append({
                        "interface": port,
                        "status": "up" if "P" in port else "down",
                        "index": s_index
                    })
                
                port_channels[pc_id] = members
        
        return port_channels
    
    def _identify_port_channel_issues(self, 
                                      pc_name: str,
                                      members: List[Dict],
                                      health: float) -> List[str]:
        """Identify Port-Channel operational issues"""
        issues = []
        
        if health < 50:
            issues.append(f"{pc_name}: Critical - Only {health}% members active")
        elif health < 75:
            issues.append(f"{pc_name}: Warning - {health}% members active")
        
        # Check for member consistency
        if len(set(m['status'] for m in members)) > 1:
            issues.append(f"{pc_name}: Inconsistent member status detected")
        
        return issues
    
    def _generate_recommendations(self, health_status: List[Dict]) -> List[str]:
        """Generate Port-Channel recommendations"""
        recommendations = []
        
        min_health = min((pc['health_percentage'] for pc in health_status), default=100)
        
        if min_health < 100:
            recommendations.append("Review member status for failed interfaces")
            recommendations.append("Verify LACP/PAgP protocol state on peer devices")
        
        return recommendations


# ============================================================================
# STP/RSTP/MSTP Analysis
# ============================================================================

@dataclass
class STPPortStatus:
    """STP port detailed status"""
    interface: str
    state: str  # forwarding, blocking, learning, listening, disabled
    role: str  # root, designated, alternate, backup
    port_cost: int
    port_priority: int
    designated_bridge: str
    designated_port: str
    forward_transitions: int


class STPAnalyzer:
    """CCIE-level STP/RSTP/MSTP analysis"""
    
    def __init__(self, hostname: str, conn):
        self.hostname = hostname
        self.conn = conn
        logging.info(f"Initialized STPAnalyzer for {hostname}")
    
    def analyze(self) -> Dict[str, Any]:
        """Comprehensive STP analysis"""
        try:
            console.print("[cyan]Analyzing STP/RSTP...[/cyan]")
            
            # Get STP root info
            root_output = self.conn.send_command("show spanning-tree root").result
            root_info = self._parse_root_info(root_output)
            
            # Get STP interface status
            interface_output = self.conn.send_command("show spanning-tree interface").result
            interface_status = self._parse_stp_interfaces(interface_output)
            
            # Get overall STP status
            summary_output = self.conn.send_command("show spanning-tree summary").result
            summary = self._parse_stp_summary(summary_output)
            
            # Check for STP issues
            issues = self._identify_stp_issues(root_info, interface_status, summary)
            
            return {
                "bridge_priority": root_info.get('bridge_priority'),
                "root_bridge": root_info.get('root_bridge'),
                "is_root": root_info.get('is_root'),
                "max_age": root_info.get('max_age'),
                "forward_delay": root_info.get('forward_delay'),
                "hello_time": root_info.get('hello_time'),
                "interfaces_status": interface_status,
                "summary": summary,
                "blocking_ports": sum(1 for i in interface_status if i['state'] == 'blocking'),
                "forwarding_ports": sum(1 for i in interface_status if i['state'] == 'forwarding'),
                "issues_detected": len(issues),
                "issues": issues,
                "recommendations": self._generate_stp_recommendations(interface_status, root_info)
            }
            
        except Exception as e:
            console.print(f"[red]STP analysis error: {e}[/red]")
            logging.error(f"STP analysis failed: {e}")
            return {}
    
    def _parse_root_info(self, output: str) -> Dict[str, Any]:
        """Parse root bridge information"""
        info = {}
        
        for line in output.split('\n'):
            if 'Root ID' in line:
                match = re.search(r'(\d+)\s+([0-9a-f:]+)', line)
                if match:
                    info['root_priority'] = match.group(1)
                    info['root_bridge'] = match.group(2)
            elif 'Bridge ID' in line:
                match = re.search(r'(\d+)\s+([0-9a-f:]+)', line)
                if match:
                    info['bridge_priority'] = match.group(1)
                    info['is_root'] = line.count('Root') > 0
            elif 'Hello Time' in line:
                match = re.search(r'(\d+)s', line)
                if match:
                    info['hello_time'] = int(match.group(1))
            elif 'Forward Delay' in line:
                match = re.search(r'(\d+)s', line)
                if match:
                    info['forward_delay'] = int(match.group(1))
            elif 'Max Age' in line:
                match = re.search(r'(\d+)s', line)
                if match:
                    info['max_age'] = int(match.group(1))
        
        return info
    
    def _parse_stp_interfaces(self, output: str) -> List[Dict[str, Any]]:
        """Parse STP interface status"""
        interfaces = []
        
        for line in output.split('\n'):
            # Match interface entries with regex
            match = re.match(
                r'^(\S+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(\d+)\s+(\d+)',
                line.strip()
            )
            if match:
                interfaces.append({
                    "interface": match.group(1),
                    "state": match.group(2).lower(),
                    "role": match.group(3).lower(),
                    "protocol": match.group(4).lower(),
                    "cost": int(match.group(5)),
                    "priority": int(match.group(6))
                })
        
        return interfaces
    
    def _parse_stp_summary(self, output: str) -> Dict[str, Any]:
        """Parse STP summary information"""
        summary = {}
        
        lines = output.split('\n')
        for line in lines:
            if 'VLAN ID' in line or 'Number of' in line:
                parts = line.split(':')
                if len(parts) == 2:
                    key = parts[0].strip().lower().replace(' ', '_')
                    value = parts[1].strip()
                    summary[key] = value
        
        return summary
    
    def _identify_stp_issues(self, 
                            root_info: Dict,
                            interface_status: List[Dict],
                            summary: Dict) -> List[str]:
        """Identify STP operational issues"""
        issues = []
        
        # Check for excessive root switches
        if len(interface_status) == 0:
            issues.append("No spanning-tree interfaces detected")
        
        # Check for many blocked ports (potential topology issue)
        blocked_count = sum(1 for i in interface_status if i['state'] == 'blocking')
        if blocked_count > 2:
            issues.append(f"High number of blocked ports ({blocked_count}) - topology may be suboptimal")
        
        # Check for high priority (could affect convergence)
        if root_info.get('is_root') and root_info.get('bridge_priority', 32768) > 8192:
            issues.append("Bridge priority is not optimized for root bridge")
        
        return issues
    
    def _generate_stp_recommendations(self, 
                                     interfaces: List[Dict],
                                     root_info: Dict) -> List[str]:
        """Generate STP recommendations"""
        recommendations = []
        
        if root_info.get('is_root'):
            recommendations.append("Verify root bridge is optimal for network topology")
        
        # Check for inconsistent costs
        costs = [i['cost'] for i in interfaces]
        if len(set(costs)) > 3:
            recommendations.append("Review port costs for consistency across trunk links")
        
        recommendations.append("Monitor BPDU transmission for convergence time")
        
        return recommendations


# ============================================================================
# HSRP/VRRP/VARP Analysis
# ============================================================================

@dataclass
class RedundancyGroupStatus:
    """Redundancy protocol group status"""
    group_id: int
    protocol: str  # HSRP, VRRP, VARP
    virtual_ip: str
    virtual_mac: str
    priority: int
    state: str  # Active, Standby, Listen
    preemption_enabled: bool
    active_router: str
    standby_router: str
    failover_count: int
    last_failover: str
    advertisement_interval: int


class RedundancyAnalyzer:
    """CCIE-level HSRP/VRRP/VARP analysis"""
    
    def __init__(self, hostname: str, conn):
        self.hostname = hostname
        self.conn = conn
        logging.info(f"Initialized RedundancyAnalyzer for {hostname}")
    
    def analyze_hsrp(self) -> Dict[str, Any]:
        """Analyze HSRP configuration and status"""
        try:
            console.print("[cyan]Analyzing HSRP...[/cyan]")
            
            summary_output = self.conn.send_command("show standby summary").result
            brief_output = self.conn.send_command("show standby brief").result
            
            groups = self._parse_hsrp_data(summary_output, brief_output)
            
            return {
                "protocol": "HSRP",
                "groups": groups,
                "total_groups": len(groups),
                "active_count": sum(1 for g in groups if g['state'] == 'Active'),
                "standby_count": sum(1 for g in groups if g['state'] == 'Standby'),
                "issues": self._identify_redundancy_issues(groups, "HSRP"),
                "recommendations": self._generate_redundancy_recommendations(groups)
            }
            
        except Exception as e:
            console.print(f"[red]HSRP analysis error: {e}[/red]")
            logging.error(f"HSRP analysis failed: {e}")
            return {}
    
    def analyze_vrrp(self) -> Dict[str, Any]:
        """Analyze VRRP configuration and status"""
        try:
            console.print("[cyan]Analyzing VRRP...[/cyan]")
            
            output = self.conn.send_command("show vrrp summary").result
            groups = self._parse_vrrp_data(output)
            
            return {
                "protocol": "VRRP",
                "groups": groups,
                "total_groups": len(groups),
                "active_count": sum(1 for g in groups if g['state'] == 'Master'),
                "backup_count": sum(1 for g in groups if g['state'] == 'Backup'),
                "issues": self._identify_redundancy_issues(groups, "VRRP"),
                "recommendations": self._generate_redundancy_recommendations(groups)
            }
            
        except Exception as e:
            console.print(f"[red]VRRP analysis error: {e}[/red]")
            logging.error(f"VRRP analysis failed: {e}")
            return {}
    
    def _parse_hsrp_data(self, summary: str, brief: str) -> List[Dict[str, Any]]:
        """Parse HSRP data"""
        groups = []
        
        lines = summary.split('\n')
        for line in lines:
            # Parse HSRP groups (implementation-specific)
            match = re.match(r'HSRP\s+(\d+)\s+(\S+)\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+(\w+)', line)
            if match:
                groups.append({
                    "group_id": int(match.group(1)),
                    "interface": match.group(2),
                    "virtual_ip": match.group(3),
                    "state": match.group(4)
                })
        
        return groups
    
    def _parse_vrrp_data(self, output: str) -> List[Dict[str, Any]]:
        """Parse VRRP data"""
        groups = []
        
        lines = output.split('\n')
        for line in lines:
            match = re.match(r'VRRP\s+(\d+)\s+(\S+)\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+(\w+)', line)
            if match:
                groups.append({
                    "group_id": int(match.group(1)),
                    "interface": match.group(2),
                    "virtual_ip": match.group(3),
                    "state": match.group(4)
                })
        
        return groups
    
    def _identify_redundancy_issues(self, 
                                    groups: List[Dict],
                                    protocol: str) -> List[str]:
        """Identify redundancy protocol issues"""
        issues = []
        
        if not groups:
            issues.append(f"No {protocol} groups configured")
            return issues
        
        states = [g.get('state') for g in groups]
        
        # Check for imbalance
        active_count = states.count('Active') + states.count('Master')
        standby_count = states.count('Standby') + states.count('Backup')
        
        if active_count == 0:
            issues.append(f"Critical: No active {protocol} groups")
        elif active_count > 1:
            issues.append(f"Warning: Multiple active {protocol} groups (split brain condition)")
        
        return issues
    
    def _generate_redundancy_recommendations(self, groups: List[Dict]) -> List[str]:
        """Generate redundancy recommendations"""
        recommendations = []
        
        if groups:
            recommendations.append("Verify preemption settings match network design")
            recommendations.append("Monitor failover times and convergence")
            recommendations.append("Validate virtual IP reachability from all VLANs")
        
        return recommendations


# ============================================================================
# VLAN Analysis
# ============================================================================

class VLANAnalyzer:
    """CCIE-level VLAN analysis"""
    
    def __init__(self, hostname: str, conn):
        self.hostname = hostname
        self.conn = conn
        logging.info(f"Initialized VLANAnalyzer for {hostname}")
    
    def analyze(self) -> Dict[str, Any]:
        """Comprehensive VLAN analysis"""
        try:
            console.print("[cyan]Analyzing VLANs...[/cyan]")
            
            vlan_output = self.conn.send_command("show vlan").result
            trunk_output = self.conn.send_command("show trunk").result
            
            vlans = self._parse_vlans(vlan_output)
            trunks = self._parse_trunks(trunk_output)
            
            return {
                "vlans": vlans,
                "trunk_ports": trunks,
                "total_vlans": len(vlans),
                "active_vlans": sum(1 for v in vlans if v['status'] == 'active'),
                "suspended_vlans": sum(1 for v in vlans if v['status'] == 'suspended'),
                "trunk_count": len(trunks),
                "issues": self._identify_vlan_issues(vlans, trunks),
                "recommendations": self._generate_vlan_recommendations(vlans, trunks)
            }
            
        except Exception as e:
            console.print(f"[red]VLAN analysis error: {e}[/red]")
            logging.error(f"VLAN analysis failed: {e}")
            return {}
    
    def _parse_vlans(self, output: str) -> List[Dict[str, Any]]:
        """Parse VLAN information"""
        vlans = []
        
        lines = output.split('\n')
        for line in lines:
            # Match VLAN entries: "1      default              active"
            match = re.match(r'^(\d+)\s+(\S+)\s+(active|suspended)', line.strip())
            if match:
                vlans.append({
                    "vlan_id": int(match.group(1)),
                    "name": match.group(2),
                    "status": match.group(3)
                })
        
        return vlans
    
    def _parse_trunks(self, output: str) -> List[Dict[str, Any]]:
        """Parse trunk information"""
        trunks = []
        
        lines = output.split('\n')
        for line in lines:
            match = re.match(r'^(\S+)\s+(\d+\.\d+q|isl)\s+(active|on)', line.strip())
            if match:
                trunks.append({
                    "interface": match.group(1),
                    "encapsulation": match.group(2),
                    "status": match.group(3)
                })
        
        return trunks
    
    def _identify_vlan_issues(self, vlans: List[Dict], trunks: List[Dict]) -> List[str]:
        """Identify VLAN configuration issues"""
        issues = []
        
        suspended = [v for v in vlans if v['status'] == 'suspended']
        if suspended:
            issues.append(f"Suspended VLANs detected: {[v['vlan_id'] for v in suspended]}")
        
        if not trunks:
            issues.append("No trunk ports configured - access-only switch")
        
        return issues
    
    def _generate_vlan_recommendations(self, vlans: List[Dict], trunks: List[Dict]) -> List[str]:
        """Generate VLAN recommendations"""
        recommendations = []
        
        recommendations.append("Verify native VLAN on all trunk ports matches topology design")
        recommendations.append("Monitor for unused/orphaned VLANs")
        
        if len(vlans) > 100:
            recommendations.append("Large number of VLANs - consider VLAN consolidation")
        
        return recommendations


# ============================================================================
# Multicast (PIM/IGMP) Analysis
# ============================================================================

class MulticastAnalyzer:
    """CCIE-level Multicast (PIM/IGMP) analysis"""
    
    def __init__(self, hostname: str, conn):
        self.hostname = hostname
        self.conn = conn
        logging.info(f"Initialized MulticastAnalyzer for {hostname}")
    
    def analyze(self) -> Dict[str, Any]:
        """Comprehensive multicast analysis"""
        try:
            console.print("[cyan]Analyzing Multicast (PIM/IGMP)...[/cyan]")
            
            pim_output = self.conn.send_command("show ip pim summary").result
            igmp_output = self.conn.send_command("show ip igmp summary").result
            route_output = self.conn.send_command("show ip mroute").result
            
            return {
                "pim_status": self._parse_pim_status(pim_output),
                "igmp_status": self._parse_igmp_status(igmp_output),
                "mroutes": self._parse_mroutes(route_output),
                "total_groups": self._count_multicast_groups(route_output),
                "rpf_check_failures": self._count_rpf_failures(route_output),
                "issues": self._identify_multicast_issues(pim_output, igmp_output, route_output),
                "recommendations": self._generate_multicast_recommendations()
            }
            
        except Exception as e:
            console.print(f"[red]Multicast analysis error: {e}[/red]")
            logging.error(f"Multicast analysis failed: {e}")
            return {}
    
    def _parse_pim_status(self, output: str) -> Dict[str, Any]:
        """Parse PIM status"""
        status = {
            "enabled": "PIM" in output,
            "mode": "",
            "interfaces": []
        }
        
        if "Sparse Mode" in output:
            status["mode"] = "Sparse"
        elif "Dense Mode" in output:
            status["mode"] = "Dense"
        
        return status
    
    def _parse_igmp_status(self, output: str) -> Dict[str, Any]:
        """Parse IGMP status"""
        status = {
            "enabled": "IGMP" in output,
            "version": 2,
            "groups": 0
        }
        
        if "IGMP v3" in output:
            status["version"] = 3
        
        match = re.search(r'(\d+)\s+groups', output)
        if match:
            status["groups"] = int(match.group(1))
        
        return status
    
    def _parse_mroutes(self, output: str) -> List[Dict[str, Any]]:
        """Parse multicast routes"""
        mroutes = []
        
        lines = output.split('\n')
        for line in lines:
            match = re.match(
                r'\(\s*(\S+),\s+(\S+)\)\s+state:\s+(\w+)',
                line.strip()
            )
            if match:
                mroutes.append({
                    "source": match.group(1),
                    "group": match.group(2),
                    "state": match.group(3)
                })
        
        return mroutes
    
    def _count_multicast_groups(self, output: str) -> int:
        """Count active multicast groups"""
        
        match = re.search(r'(\d+)\s+routes,\s+(\d+)\s+groups', output)
        if match:
            return int(match.group(2))
        return 0
    
    def _count_rpf_failures(self, output: str) -> int:
        """Count RPF check failures"""
        
        return len(re.findall(r'RPF fail', output))
    
    def _identify_multicast_issues(self, 
                                   pim_output: str,
                                   igmp_output: str,
                                   route_output: str) -> List[str]:
        """Identify multicast issues"""
        issues = []
        
        if "PIM" not in pim_output:
            issues.append("PIM not enabled - multicast routing will fail")
        
        rpf_fails = self._count_rpf_failures(route_output)
        if rpf_fails > 0:
            issues.append(f"RPF check failures detected ({rpf_fails})")
        
        return issues
    
    def _generate_multicast_recommendations(self) -> List[str]:
        """Generate multicast recommendations"""
        recommendations = [
            "Ensure RP is reachable from all PIM-enabled interfaces",
            "Verify BSR (Bootstrap Router) is active if using auto-RP",
            "Monitor for multicast traffic storms",
            "Review IGMP snooping configuration on switches"
        ]
        
        return recommendations


# ============================================================================
# SNMP Configuration Audit
# ============================================================================

class SNMPAudit:
    """CCIE-level SNMP security audit"""
    
    def __init__(self, hostname: str, conn):
        self.hostname = hostname
        self.conn = conn
        logging.info(f"Initialized SNMPAudit for {hostname}")
    
    def audit(self) -> Dict[str, Any]:
        """Comprehensive SNMP audit"""
        try:
            console.print("[cyan]Auditing SNMP Configuration...[/cyan]")
            
            snmp_output = self.conn.send_command("show snmp").result
            
            return {
                "enabled": self._is_snmp_enabled(snmp_output),
                "versions": self._get_snmp_versions(snmp_output),
                "security_issues": self._identify_snmp_issues(snmp_output),
                "recommendations": self._generate_snmp_recommendations(snmp_output),
                "raw_status": self._parse_snmp_config(snmp_output)
            }
            
        except Exception as e:
            console.print(f"[red]SNMP audit error: {e}[/red]")
            logging.error(f"SNMP audit failed: {e}")
            return {}
    
    def _is_snmp_enabled(self, output: str) -> bool:
        """Check if SNMP is enabled"""
        return "SNMP" in output and "enabled" in output
    
    def _get_snmp_versions(self, output: str) -> List[str]:
        """Get configured SNMP versions"""
        versions = []
        
        if "v1" in output or "version 1" in output:
            versions.append("v1")
        if "v2c" in output or "version 2" in output:
            versions.append("v2c")
        if "v3" in output or "version 3" in output:
            versions.append("v3")
        
        return versions
    
    def _identify_snmp_issues(self, output: str) -> List[str]:
        """Identify SNMP security issues"""
        issues = []
        
        if "SNMPv1" in output or "v1" in output:
            issues.append("critical: SNMPv1 detected - security risk, use SNMPv3")
        
        if "SNMPv2c" in output and "community" in output:
            issues.append("warning: SNMPv2c community strings not encrypted")
        
        if "public" in output.lower() or "private" in output.lower():
            issues.append("critical: Default community strings may be configured")
        
        return issues
    
    def _parse_snmp_config(self, output: str) -> Dict[str, Any]:
        """Parse SNMP configuration"""
        config = {}
        
        lines = output.split('\n')
        for line in lines:
            if 'community' in line.lower():
                config['communities_found'] = True
            if 'trap' in line.lower():
                config['traps_configured'] = True
        
        return config
    
    def _generate_snmp_recommendations(self, output: str) -> List[str]:
        """Generate SNMP security recommendations"""
        recommendations = [
            "Implement SNMPv3 with strong authentication and privacy",
            "Restrict SNMP access via ACLs",
            "Monitor SNMP access logs",
            "Configure SNMP read-only community for monitoring"
        ]
        
        return recommendations


# ============================================================================
# NetFlow Configuration Analysis
# ============================================================================

class NetFlowAnalyzer:
    """CCIE-level NetFlow/sFlow analysis"""
    
    def __init__(self, hostname: str, conn):
        self.hostname = hostname
        self.conn = conn
        logging.info(f"Initialized NetFlowAnalyzer for {hostname}")
    
    def analyze(self) -> Dict[str, Any]:
        """Analyze NetFlow/sFlow configuration"""
        try:
            console.print("[cyan]Analyzing NetFlow/sFlow...[/cyan]")
            
            netflow_output = self.conn.send_command("show flow monitor").result
            
            return {
                "enabled": self._is_netflow_enabled(netflow_output),
                "version": self._get_netflow_version(netflow_output),
                "collectors": self._get_collectors(netflow_output),
                "sampling_rate": self._get_sampling_rate(netflow_output),
                "export_interval": self._get_export_interval(netflow_output),
                "issues": self._identify_netflow_issues(netflow_output),
                "recommendations": self._generate_netflow_recommendations()
            }
            
        except Exception as e:
            console.print(f"[red]NetFlow analysis error: {e}[/red]")
            logging.error(f"NetFlow analysis failed: {e}")
            return {}
    
    def _is_netflow_enabled(self, output: str) -> bool:
        """Check if NetFlow is enabled"""
        return "NetFlow" in output or "Flow" in output
    
    def _get_netflow_version(self, output: str) -> str:
        """Get NetFlow version"""
        if "v9" in output:
            return "v9"
        elif "v5" in output:
            return "v5"
        elif "ipfix" in output.lower():
            return "IPFIX"
        return "unknown"
    
    def _get_collectors(self, output: str) -> List[str]:
        """Get configured collectors"""
        collectors = []
        
        matches = re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)', output)
        for match in matches:
            collectors.append(f"{match[0]}:{match[1]}")
        
        return collectors
    
    def _get_sampling_rate(self, output: str) -> str:
        """Get sampling rate"""
        
        match = re.search(r'sampling rate[:\s]+([0-9/]+)', output, re.IGNORECASE)
        if match:
            return match.group(1)
        return "1:1"
    
    def _get_export_interval(self, output: str) -> str:
        """Get export interval"""
        
        match = re.search(r'export interval[:\s]+(\d+)', output, re.IGNORECASE)
        if match:
            return f"{match.group(1)} seconds"
        return "60 seconds"
    
    def _identify_netflow_issues(self, output: str) -> List[str]:
        """Identify NetFlow issues"""
        issues = []
        
        if "NetFlow" not in output:
            issues.append("NetFlow not configured")
        
        if not self._get_collectors(output):
            issues.append("No collectors configured")
        
        sampling = self._get_sampling_rate(output)
        if ":100" in sampling or ":1000" in sampling:
            issues.append(f"High sampling rate ({sampling}) may lose visibility")
        
        return issues
    
    def _generate_netflow_recommendations(self) -> List[str]:
        """Generate NetFlow recommendations"""
        recommendations = [
            "Use NetFlow v9 or IPFIX for better feature support",
            "Configure sampling 1:128 to 1:256 for carrier networks",
            "Verify collector reachability and buffer status",
            "Monitor export latency and packet loss"
        ]
        
        return recommendations


# ============================================================================
# UDLD (Unidirectional Link Detection) Analysis
# ============================================================================

class UDLDAnalyzer:
    """CCIE-level UDLD analysis"""
    
    def __init__(self, hostname: str, conn):
        self.hostname = hostname
        self.conn = conn
        logging.info(f"Initialized UDLDAnalyzer for {hostname}")
    
    def analyze(self) -> Dict[str, Any]:
        """Analyze UDLD configuration and status"""
        try:
            console.print("[cyan]Analyzing UDLD...[/cyan]")
            
            udld_output = self.conn.send_command("show udld status").result
            interface_output = self.conn.send_command("show udld interface").result
            
            return {
                "global_enabled": self._is_udld_enabled(udld_output),
                "aggressive_mode": self._is_aggressive_mode(udld_output),
                "interfaces": self._parse_udld_interfaces(interface_output),
                "disabled_interfaces": self._count_disabled_interfaces(interface_output),
                "unidirectional_detected": self._count_unidirectional(interface_output),
                "issues": self._identify_udld_issues(udld_output, interface_output),
                "recommendations": self._generate_udld_recommendations(udld_output)
            }
            
        except Exception as e:
            console.print(f"[red]UDLD analysis error: {e}[/red]")
            logging.error(f"UDLD analysis failed: {e}")
            return {}
    
    def _is_udld_enabled(self, output: str) -> bool:
        """Check if UDLD is enabled"""
        return "enabled" in output.lower()
    
    def _is_aggressive_mode(self, output: str) -> bool:
        """Check if aggressive mode is enabled"""
        return "aggressive" in output.lower()
    
    def _parse_udld_interfaces(self, output: str) -> List[Dict[str, str]]:
        """Parse UDLD per-interface status"""
        interfaces = []
        
        lines = output.split('\n')
        for line in lines:
            match = re.match(r'^(\S+)\s+(enabled|disabled)\s+(\w+)', line.strip())
            if match:
                interfaces.append({
                    "interface": match.group(1),
                    "status": match.group(2),
                    "state": match.group(3)
                })
        
        return interfaces
    
    def _count_disabled_interfaces(self, output: str) -> int:
        """Count disabled UDLD interfaces"""
        return len(re.findall(r'disabled', output, re.IGNORECASE))
    
    def _count_unidirectional(self, output: str) -> int:
        """Count unidirectional link detections"""
        return len(re.findall(r'unidirectional', output, re.IGNORECASE))
    
    def _identify_udld_issues(self, udld_status: str, interface_status: str) -> List[str]:
        """Identify UDLD issues"""
        issues = []
        
        if not self._is_udld_enabled(udld_status):
            issues.append("UDLD globally disabled - unidirectional links cannot be detected")
        
        if self._count_unidirectional(interface_status) > 0:
            issues.append(f"Unidirectional links detected ({self._count_unidirectional(interface_status)})")
        
        disabled = self._count_disabled_interfaces(interface_status)
        if disabled > 5:
            issues.append(f"High number of disabled UDLD interfaces ({disabled})")
        
        return issues
    
    def _generate_udld_recommendations(self, output: str) -> List[str]:
        """Generate UDLD recommendations"""
        recommendations = []
        
        if not self._is_udld_enabled(output):
            recommendations.append("Enable UDLD globally on all switches in redundant topology")
        
        if not self._is_aggressive_mode(output):
            recommendations.append("Consider enabling aggressive mode for automatic interface recovery")
        
        recommendations.append("Monitor UDLD events in syslog for early detection")
        
        return recommendations


# ============================================================================
# Comprehensive Protocol Analyzer (Master Orchestrator)
# ============================================================================

class ComprehensiveProtocolAnalyzer:
    """Master orchestrator for all protocol-level analysis"""
    
    def __init__(self, hostname: str, host_ip: str, device_os: str, conn):
        self.hostname = hostname
        self.host_ip = host_ip
        self.device_os = device_os
        self.conn = conn
        
        # Initialize all analyzers
        self.port_channel = PortChannelAnalyzer(hostname, conn)
        self.stp = STPAnalyzer(hostname, conn)
        self.redundancy = RedundancyAnalyzer(hostname, conn)
        self.vlan = VLANAnalyzer(hostname, conn)
        self.multicast = MulticastAnalyzer(hostname, conn)
        self.snmp = SNMPAudit(hostname, conn)
        self.netflow = NetFlowAnalyzer(hostname, conn)
        self.udld = UDLDAnalyzer(hostname, conn)
    
    def run_all_analysis(self) -> Dict[str, Any]:
        """Run comprehensive protocol analysis"""
        try:
            console.print("[bold cyan]Running Comprehensive CCIE-Level Protocol Analysis[/bold cyan]")
            
            analysis_results = {
                "timestamp": datetime.now().isoformat(),
                "hostname": self.hostname,
                "host_ip": self.host_ip,
                "device_os": self.device_os,
                "analyses": {}
            }
            
            # Run each analyzer
            analysis_results["analyses"]["port_channels"] = self.port_channel.analyze()
            analysis_results["analyses"]["stp"] = self.stp.analyze()
            analysis_results["analyses"]["hsrp"] = self.redundancy.analyze_hsrp()
            analysis_results["analyses"]["vlans"] = self.vlan.analyze()
            analysis_results["analyses"]["multicast"] = self.multicast.analyze()
            analysis_results["analyses"]["snmp_audit"] = self.snmp.audit()
            analysis_results["analyses"]["netflow"] = self.netflow.analyze()
            analysis_results["analyses"]["udld"] = self.udld.analyze()
            
            # Aggregate issues and recommendations
            all_issues = []
            all_recommendations = []
            
            for analysis_type, result in analysis_results["analyses"].items():
                if isinstance(result, dict):
                    all_issues.extend(result.get("issues", []))
                    all_recommendations.extend(result.get("recommendations", []))
            
            analysis_results["total_issues"] = len(all_issues)
            analysis_results["total_recommendations"] = len(all_recommendations)
            analysis_results["issues_summary"] = all_issues[:10]  # Top 10
            analysis_results["recommendations_summary"] = all_recommendations[:10]
            
            return analysis_results
            
        except Exception as e:
            console.print(f"[red]Comprehensive analysis error: {e}[/red]")
            logging.error(f"Comprehensive protocol analysis failed: {e}")
            return {}
