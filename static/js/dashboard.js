$(document).ready(function() {
    loadStats();
    loadIOCs();
    loadTrend();
    loadTypes();
    loadThreatLevels();
    initMap();
    // Refresh every 30 seconds
    setInterval(function() {
        loadStats();
        loadIOCs();
    }, 30000);
});

function loadStats() {
    $.get('/api/stats', function(data) {
        $('#total-iocs').text(data.total);
        $('#high-severity').text(data.high);
        $('#unique-sources').text(data.sources);
        $('#last-updated').text(data.last_seen ? new Date(data.last_seen).toLocaleString() : 'Never');
    });
}

function loadIOCs() {
    $.get('/api/iocs', function(data) {
        let tbody = $('#ioc-table tbody');
        tbody.empty();
        data.forEach(function(ioc) {
            let levelClass = 'badge bg-success';
            if (ioc.threat_level === 'High') levelClass = 'badge bg-danger';
            else if (ioc.threat_level === 'Medium') levelClass = 'badge bg-warning text-dark';
            let tags = ioc.tags ? ioc.tags.join(', ') : '';
            let row = `<tr>
                <td>${ioc.value}</td>
                <td>${ioc.type}</td>
                <td><span class="${levelClass}">${ioc.threat_level}</span></td>
                <td>${new Date(ioc.last_seen).toLocaleString()}</td>
                <td>${tags}</td>
                <td><button class="btn btn-sm btn-outline-light" onclick="openTagModal('${ioc.value}')">Tag</button></td>
            </tr>`;
            tbody.append(row);
        });
    });
}

function loadTrend() {
    $.get('/api/trend', function(data) {
        const labels = data.map(d => d._id);
        const counts = data.map(d => d.count);
        const ctx = document.getElementById('trendChart').getContext('2d');
        new Chart(ctx, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Threats per day',
                    data: counts,
                    borderColor: 'rgb(255, 99, 132)',
                    backgroundColor: 'rgba(255, 99, 132, 0.2)',
                }]
            },
            options: { responsive: true }
        });
    });
}

function loadTypes() {
    $.get('/api/types', function(data) {
        const labels = data.map(d => d._id);
        const counts = data.map(d => d.count);
        const ctx = document.getElementById('typeChart').getContext('2d');
        new Chart(ctx, {
            type: 'pie',
            data: {
                labels: labels,
                datasets: [{
                    data: counts,
                    backgroundColor: ['#ff6384', '#36a2eb', '#ffce56', '#4bc0c0'],
                }]
            }
        });
    });
}

function loadThreatLevels() {
    $.get('/api/threat-levels', function(data) {
        const ctx = document.getElementById('levelChart').getContext('2d');
        new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['High', 'Medium', 'Low'],
                datasets: [{
                    data: [data.High, data.Medium, data.Low],
                    backgroundColor: ['#dc3545', '#ffc107', '#28a745']
                }]
            }
        });
    });
}

function initMap() {
    var map = L.map('map').setView([20, 0], 2);
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
        attribution: '© OpenStreetMap contributors'
    }).addTo(map);
    $.get('/api/geoips', function(ips) {
        ips.forEach(ip => {
            // Use ip-api.com (free, no key) - beware rate limits
            $.get(`http://ip-api.com/json/${ip}`, function(geo) {
                if (geo.status === 'success') {
                    L.marker([geo.lat, geo.lon]).addTo(map)
                        .bindPopup(`${ip}<br>${geo.country} (${geo.city})`);
                }
            }).fail(function() {
                // ignore failed lookups
            });
        });
    });
}

function openTagModal(value) {
    $('#tagIocValue').val(value);
    $('#tagModal').modal('show');
}

function saveTag() {
    let value = $('#tagIocValue').val();
    let tag = $('#tagInput').val();
    if (!tag) return;
    $.ajax({
        url: '/tag',
        method: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({value: value, tag: tag}),
        success: function() {
            $('#tagModal').modal('hide');
            $('#tagInput').val('');
            loadIOCs();
        },
        error: function(xhr) {
            alert('Error: ' + (xhr.responseJSON.error || 'Unknown error'));
        }
    });
}