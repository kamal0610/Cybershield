let threatChart = null;

function renderIncidents(incidents) {
    const container = document.getElementById('incidentsList');
    if (!container) {
        return;
    }

    container.innerHTML = '';

    incidents.forEach((incident) => {
        const row = document.createElement('div');
        row.className = 'incident';
        row.textContent = `${incident.time || 'Now'} • ${incident.message || 'Network Activity Detected'} • ${incident.ip || 'N/A'}`;
        container.appendChild(row);
    });
}

async function refreshIncidents() {
    try {
        const response = await fetch('/dashboard/incidents-data');
        if (!response.ok) {
            return;
        }

        const incidents = await response.json();
        renderIncidents(incidents);
    } catch (error) {
        console.error('Unable to refresh incidents:', error);
    }
}

async function refreshThreatChart() {
    const ctx = document.getElementById('threatChart');
    if (!ctx) {
        return;
    }

    try {
        const response = await fetch('/dashboard/graph-data');
        if (!response.ok) {
            return;
        }

        const payload = await response.json();
        if (!payload.labels || !payload.data) {
            return;
        }

        if (!threatChart) {
            threatChart = new Chart(ctx, {
                type: 'line',
                data: {
                    labels: payload.labels,
                    datasets: [{
                        label: 'Threats Detected',
                        data: payload.data,
                        borderColor: '#ff6b00',
                        backgroundColor: 'rgba(255,107,0,0.2)',
                        fill: true,
                        tension: 0.4
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: {
                            labels: {
                                color: 'white'
                            }
                        }
                    },
                    scales: {
                        x: {
                            ticks: {
                                color: 'white'
                            }
                        },
                        y: {
                            ticks: {
                                color: 'white'
                            }
                        }
                    }
                }
            });
        } else {
            threatChart.data.labels = payload.labels;
            threatChart.data.datasets[0].data = payload.data;
            threatChart.update();
        }
    } catch (error) {
        console.error('Unable to refresh threat chart:', error);
    }
}

refreshThreatChart();
refreshIncidents();
setInterval(refreshThreatChart, 4000);
setInterval(refreshIncidents, 4000);