// Honeypot Dataset loaded directly for instant client-side execution
const SOC_DATA = {
    summary: {
        total_honeypot_attacks: 141,
        daily_attack_rate: "12.229/d",
        suricata_doublepulsar_alerts: 1601,
        top_cve: "CVE-2012-0152",
        primary_targeted_port: 23
    },
    honeypot_distribution: [
        { honeypot: "Cowrie", type: "Cowrie (SSH/Telnet)", attacks: 97 },
        { honeypot: "H0neytr4p", type: "H0neytr4p (Dynamic Port)", attacks: 14 },
        { honeypot: "Dionaea", type: "Dionaea (SMB/Malware)", attacks: 13 },
        { honeypot: "RDPHoneypot", type: "RDPHoneypot (RDP)", attacks: 6 },
        { honeypot: "Tanner", type: "Tanner (Web Application)", attacks: 6 },
        { honeypot: "Ciscoasa", type: "Ciscoasa (Cisco ASA)", attacks: 3 }
    ],
    attacker_ips: [
        { ip: "80.195.138.223", count: 18, country: "UK", asn: "AS5089 Virgin Media" },
        { ip: "185.241.208.245", count: 8, country: "DE/SC", asn: "AS210558 1337 Services" },
        { ip: "187.132.237.112", count: 8, country: "MX", asn: "AS8151 UNINET" },
        { ip: "193.140.142.9", count: 6, country: "TR", asn: "AS8517 Academic Net" },
        { ip: "81.214.142.193", count: 6, country: "TR", asn: "AS9121 Turk Telekom" },
        { ip: "138.97.188.93", count: 5, country: "BR", asn: "AS264191 Eagnet" },
        { ip: "179.56.250.185", count: 4, country: "BR", asn: "AS264191 Eagnet" },
        { ip: "197.90.236.10", count: 4, country: "ZA", asn: "AS37154 Liquid" },
        { ip: "20.65.194.180", count: 4, country: "US", asn: "AS8075 Microsoft" },
        { ip: "201.234.66.139", count: 4, country: "CO", asn: "AS13188 CDN Ltd" }
    ],
    attacker_asns: [
        { asn: "AS5089", name: "Virgin Media", count: 18 },
        { asn: "AS4134", name: "Chinanet", count: 10 },
        { asn: "AS210558", name: "1337 Services GmbH", count: 9 },
        { asn: "AS8151", name: "UNINET", count: 8 },
        { asn: "AS8517", name: "National Academic Net", count: 6 },
        { asn: "AS9121", name: "Turk Telekom", count: 6 },
        { asn: "AS264191", name: "Eagnet Telecomunicacoes", count: 5 },
        { asn: "AS3549", name: "Level 3 Parent, LLC", count: 4 },
        { asn: "AS8075", name: "Microsoft Corporation", count: 4 },
        { asn: "AS13188", name: "Content Delivery Network Ltd", count: 4 }
    ],
    targeted_ports: [
        { port: 23, service: "Telnet (IoT/Mirai Botnets)", count: 33 },
        { port: 443, service: "HTTPS (Web Recon)", count: 14 },
        { port: 445, service: "SMB (DoublePulsar / EternalBlue)", count: 13 },
        { port: 22, service: "SSH (Brute Force)", count: 13 },
        { port: 80, service: "HTTP (Web Probing)", count: 6 }
    ],
    suricata_signatures: [
        { id: 2024766, description: "ET EXPLOIT DoublePulsar Backdoor installation communication", count: 1601, severity: "CRITICAL" },
        { id: 2210061, description: "SURICATA STREAM spurious retransmission", count: 132, severity: "INFO" },
        { id: 2002752, description: "ET INFO Reserved Internal IP Traffic", count: 90, severity: "INFO" },
        { id: 2009582, description: "ET SCAN NMAP -sS window 1024", count: 20, severity: "MEDIUM" },
        { id: 2001117, description: "ET DNS Standard query response, Name Error", count: 12, severity: "INFO" },
        { id: 2100486, description: "GPL ICMP Destination Unreachable", count: 10, severity: "LOW" },
        { id: 2210037, description: "SURICATA STREAM FIN recv but no session", count: 8, severity: "LOW" },
        { id: 2402000, description: "ET DROP Dshield Block Listed Source group 1", count: 8, severity: "HIGH" },
        { id: 2210062, description: "SURICATA STREAM reassembly depth reached", count: 7, severity: "LOW" },
        { id: 2014384, description: "ET DOS Microsoft Remote Desktop (RDP) Syn-Reset DoS", count: 5, severity: "HIGH" }
    ],
    cves: [
        { cve_id: "CVE-2012-0152", title: "Microsoft RDP Remote Code Execution / DoS (MS12-020)", count: 5, severity: "HIGH" }
    ]
};

// Global Chart References
let charts = {};

document.addEventListener("DOMContentLoaded", () => {
    initCharts();
    populateIOCTable();
});

// Initialize Chart.js Data Visualizations
function initCharts() {
    Chart.defaults.color = '#94a3b8';
    Chart.defaults.font.family = "'Inter', sans-serif";

    // 1. Honeypot Distribution Donut Chart
    const ctxHoneypot = document.getElementById("honeypotChart").getContext("2d");
    charts.honeypot = new Chart(ctxHoneypot, {
        type: 'doughnut',
        data: {
            labels: SOC_DATA.honeypot_distribution.map(d => d.honeypot),
            datasets: [{
                data: SOC_DATA.honeypot_distribution.map(d => d.attacks),
                backgroundColor: ['#00f2fe', '#8b5cf6', '#ef4444', '#f59e0b', '#10b981', '#3b82f6'],
                borderWidth: 2,
                borderColor: '#0b0f19'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'right', labels: { boxWidth: 12, padding: 15 } }
            }
        }
    });

    // 2. Destination Port Histogram Bar Chart
    const ctxPort = document.getElementById("portChart").getContext("2d");
    charts.port = new Chart(ctxPort, {
        type: 'bar',
        data: {
            labels: SOC_DATA.targeted_ports.map(d => `Port ${d.port} (${d.service.split(' ')[0]})`),
            datasets: [{
                label: 'Inbound Attacks',
                data: SOC_DATA.targeted_ports.map(d => d.count),
                backgroundColor: 'rgba(0, 242, 254, 0.7)',
                borderColor: '#00f2fe',
                borderWidth: 1,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                x: { grid: { display: false } }
            }
        }
    });

    // 3. Top Attacker ASNs Bar Chart
    const ctxASN = document.getElementById("asnChart").getContext("2d");
    charts.asn = new Chart(ctxASN, {
        type: 'bar',
        data: {
            labels: SOC_DATA.attacker_asns.map(d => `${d.asn} (${d.name})`),
            datasets: [{
                label: 'Attack Volume',
                data: SOC_DATA.attacker_asns.map(d => d.count),
                backgroundColor: 'rgba(139, 92, 246, 0.7)',
                borderColor: '#8b5cf6',
                borderWidth: 1,
                borderRadius: 6
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { grid: { display: false } }
            }
        }
    });

    // 4. Top Attacker Source IPs Bar Chart
    const ctxIP = document.getElementById("ipChart").getContext("2d");
    charts.ip = new Chart(ctxIP, {
        type: 'bar',
        data: {
            labels: SOC_DATA.attacker_ips.map(d => `${d.ip} [${d.country}]`),
            datasets: [{
                label: 'Honeypot Hits',
                data: SOC_DATA.attacker_ips.map(d => d.count),
                backgroundColor: 'rgba(239, 68, 68, 0.7)',
                borderColor: '#ef4444',
                borderWidth: 1,
                borderRadius: 6
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { grid: { display: false } }
            }
        }
    });
}

// Switch SOC Lifecycle Tabs
function switchTab(tabId) {
    document.querySelectorAll(".step-btn").forEach(btn => {
        btn.classList.toggle("active", btn.dataset.tab === tabId);
    });
    document.querySelectorAll(".tab-panel").forEach(panel => {
        panel.classList.toggle("active", panel.id === `panel-${tabId}`);
    });
}

// Populate Threat Intelligence Table
function populateIOCTable() {
    const tbody = document.getElementById("iocTableBody");
    tbody.innerHTML = "";

    const items = [];

    // Add IPs
    SOC_DATA.attacker_ips.forEach(ip => {
        items.push({
            cat: "IP",
            value: ip.ip,
            desc: `Attacker Source IP • ${ip.asn}`,
            count: ip.count,
            risk: ip.count > 10 ? "HIGH" : "MEDIUM",
            badgeClass: ip.count > 10 ? "badge-red" : "badge-amber"
        });
    });

    // Add ASNs
    SOC_DATA.attacker_asns.forEach(asn => {
        items.push({
            cat: "ASN",
            value: asn.asn,
            desc: `Autonomous System • ${asn.name}`,
            count: asn.count,
            risk: asn.count > 10 ? "HIGH" : "MEDIUM",
            badgeClass: asn.count > 10 ? "badge-red" : "badge-amber"
        });
    });

    // Add Targeted Ports
    SOC_DATA.targeted_ports.forEach(p => {
        items.push({
            cat: "PORT",
            value: `Port ${p.port}`,
            desc: `Destination Port • ${p.service}`,
            count: p.count,
            risk: p.port === 445 || p.port === 23 ? "HIGH" : "MEDIUM",
            badgeClass: p.port === 445 || p.port === 23 ? "badge-red" : "badge-amber"
        });
    });

    // Add Suricata Alerts
    SOC_DATA.suricata_signatures.forEach(sig => {
        items.push({
            cat: "ALERT",
            value: `SID:${sig.id}`,
            desc: sig.description,
            count: sig.count,
            risk: sig.severity,
            badgeClass: sig.severity === "CRITICAL" ? "badge-red" : (sig.severity === "HIGH" ? "badge-amber" : "badge-blue")
        });
    });

    // Add CVEs
    SOC_DATA.cves.forEach(cve => {
        items.push({
            cat: "CVE",
            value: cve.cve_id,
            desc: cve.title,
            count: cve.count,
            risk: cve.severity,
            badgeClass: "badge-red"
        });
    });

    items.forEach(item => {
        const tr = document.createElement("tr");
        tr.className = "ioc-row";
        tr.dataset.cat = item.cat;
        tr.innerHTML = `
            <td><span class="tag-cat ${item.cat.toLowerCase()}">${item.cat}</span></td>
            <td><strong>${item.value}</strong></td>
            <td>${item.desc}</td>
            <td><strong>${item.count.toLocaleString()}</strong></td>
            <td><span class="badge ${item.badgeClass}">${item.risk}</span></td>
        `;
        tbody.appendChild(tr);
    });
}

// Filter Table dynamically
function filterTable() {
    const query = document.getElementById("iocSearch").value.toLowerCase();
    const filterCat = document.getElementById("iocFilter").value;
    const rows = document.querySelectorAll("#iocTableBody tr");

    rows.forEach(row => {
        const text = row.innerText.toLowerCase();
        const cat = row.dataset.cat;
        const matchesQuery = text.includes(query);
        const matchesCat = filterCat === "ALL" || cat === filterCat;

        row.style.display = matchesQuery && matchesCat ? "" : "none";
    });
}

// Export IOC JSON
function exportIOCs() {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(SOC_DATA, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", "tpot_soc_iocs.json");
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
}
