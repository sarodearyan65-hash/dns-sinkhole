"""
Flask Admin Dashboard
Web UI for:
  - Live query stats and charts
  - Blacklist management (add / remove / search)
  - Query log viewer
  - Threat feed management
"""

from flask import Flask, render_template_string, jsonify, request, redirect, url_for, flash
from database import Database
from threat_feed import ThreatFeedManager
import threading

app = Flask(__name__)
app.secret_key = "dns-sinkhole-secret-key"

db = Database()
feed_mgr = ThreatFeedManager(db=db)

# ─────────────────────────────────────────────────────────────
# HTML Template (single-file for portability)
# ─────────────────────────────────────────────────────────────

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>DNS Sinkhole Dashboard</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4"></script>
  <style>
    :root {
      --bg: #1e1e2e; --surface: #2a2a3e; --accent: #e879a0;
      --text: #cdd6f4; --muted: #6c7086; --green: #a6e3a1; --red: #f38ba8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', sans-serif; }
    header {
      background: var(--surface); padding: 1rem 2rem;
      display: flex; align-items: center; gap: 1rem;
      border-bottom: 2px solid var(--accent);
    }
    header h1 { font-size: 1.4rem; color: var(--accent); }
    header span { font-size: .85rem; color: var(--muted); }
    nav { display: flex; gap: 1rem; margin-left: auto; }
    nav a { color: var(--text); text-decoration: none; font-size: .9rem; padding: .4rem .8rem;
             border-radius: 6px; transition: background .2s; }
    nav a:hover, nav a.active { background: var(--accent); color: #fff; }

    main { padding: 2rem; max-width: 1200px; margin: 0 auto; }
    h2 { color: var(--accent); margin-bottom: 1.2rem; font-size: 1.2rem; }

    .stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
                  gap: 1rem; margin-bottom: 2rem; }
    .stat-card { background: var(--surface); border-radius: 10px; padding: 1.2rem;
                  border-left: 4px solid var(--accent); }
    .stat-card .value { font-size: 2rem; font-weight: 700; color: var(--accent); }
    .stat-card .label { font-size: .8rem; color: var(--muted); margin-top: .3rem; }

    .chart-row { display: grid; grid-template-columns: 2fr 1fr; gap: 1.5rem; margin-bottom: 2rem; }
    .card { background: var(--surface); border-radius: 10px; padding: 1.5rem; }

    table { width: 100%; border-collapse: collapse; font-size: .85rem; }
    th { text-align: left; padding: .6rem .8rem; color: var(--muted);
         border-bottom: 1px solid #3a3a5c; }
    td { padding: .55rem .8rem; border-bottom: 1px solid #2e2e44; }
    tr:hover td { background: #2e2e44; }
    .badge { display: inline-block; padding: .2rem .55rem; border-radius: 12px;
              font-size: .75rem; font-weight: 600; }
    .badge-blocked { background: #f38ba820; color: var(--red); }
    .badge-allowed { background: #a6e3a120; color: var(--green); }

    .form-row { display: flex; gap: .8rem; margin-bottom: 1.2rem; flex-wrap: wrap; }
    input[type=text] { flex: 1; min-width: 200px; background: #1e1e2e; border: 1px solid #3a3a5c;
                        color: var(--text); padding: .55rem .9rem; border-radius: 7px;
                        font-size: .9rem; outline: none; }
    input[type=text]:focus { border-color: var(--accent); }
    button, .btn { background: var(--accent); color: #fff; border: none;
                    padding: .55rem 1.2rem; border-radius: 7px; cursor: pointer;
                    font-size: .9rem; font-weight: 600; transition: opacity .2s; text-decoration: none; }
    button:hover, .btn:hover { opacity: .85; }
    .btn-danger { background: var(--red); }
    .alert { padding: .8rem 1rem; border-radius: 7px; margin-bottom: 1rem; font-size: .9rem; }
    .alert-success { background: #a6e3a120; color: var(--green); border: 1px solid var(--green); }
    .alert-error   { background: #f38ba820; color: var(--red);   border: 1px solid var(--red); }
    section { margin-bottom: 2.5rem; }
  </style>
</head>
<body>
<header>
  <h1>🛡 DNS Sinkhole</h1>
  <span>Real-time DNS threat filtering</span>
  <nav>
    <a href="#stats" class="active">Dashboard</a>
    <a href="#blacklist">Blacklist</a>
    <a href="#logs">Query Logs</a>
    <a href="#feeds">Threat Feeds</a>
  </nav>
</header>

<main>
  {% with messages = get_flashed_messages(with_categories=true) %}
    {% for cat, msg in messages %}
      <div class="alert alert-{{ cat }}">{{ msg }}</div>
    {% endfor %}
  {% endwith %}

  <!-- ── STATS ── -->
  <section id="stats">
    <h2>📊 Live Statistics</h2>
    <div class="stat-grid">
      <div class="stat-card">
        <div class="value">{{ stats.total_queries }}</div>
        <div class="label">Total Queries</div>
      </div>
      <div class="stat-card">
        <div class="value" style="color:var(--red)">{{ stats.total_blocked_queries }}</div>
        <div class="label">Blocked Queries</div>
      </div>
      <div class="stat-card">
        <div class="value" style="color:var(--green)">{{ stats.allowed_queries }}</div>
        <div class="label">Allowed Queries</div>
      </div>
      <div class="stat-card">
        <div class="value">{{ stats.block_rate }}%</div>
        <div class="label">Block Rate</div>
      </div>
      <div class="stat-card">
        <div class="value">{{ stats.total_blacklisted_domains }}</div>
        <div class="label">Blacklisted Domains</div>
      </div>
    </div>

    <div class="chart-row">
      <div class="card">
        <h2>Queries Last 24h</h2>
        <canvas id="hourlyChart" height="80"></canvas>
      </div>
      <div class="card">
        <h2>Top Blocked Domains</h2>
        <table>
          <tr><th>Domain</th><th>Hits</th></tr>
          {% for row in stats.top_blocked_domains %}
          <tr>
            <td>{{ row.domain }}</td>
            <td><span class="badge badge-blocked">{{ row.hits }}</span></td>
          </tr>
          {% else %}
          <tr><td colspan="2" style="color:var(--muted)">No blocked queries yet</td></tr>
          {% endfor %}
        </table>
      </div>
    </div>
  </section>

  <!-- ── BLACKLIST ── -->
  <section id="blacklist">
    <h2>🚫 Blacklist Management</h2>
    <form method="POST" action="/add_domain">
      <div class="form-row">
        <input type="text" name="domain" placeholder="domain.com" required/>
        <input type="text" name="reason" placeholder="Reason (optional)"/>
        <button type="submit">Add Domain</button>
      </div>
    </form>
    <form method="GET" action="/" style="margin-bottom:1rem">
      <div class="form-row">
        <input type="text" name="search" placeholder="Search blacklist..." value="{{ search }}"/>
        <button type="submit">Search</button>
        {% if search %}<a href="/" class="btn" style="background:#3a3a5c">Clear</a>{% endif %}
      </div>
    </form>
    <div class="card">
      <table>
        <tr><th>Domain</th><th>Reason</th><th>Source</th><th>Added</th><th>Action</th></tr>
        {% for row in blacklist %}
        <tr>
          <td>{{ row.domain }}</td>
          <td>{{ row.reason }}</td>
          <td><span class="badge badge-blocked">{{ row.source }}</span></td>
          <td style="color:var(--muted);font-size:.8rem">{{ row.added_on }}</td>
          <td>
            <form method="POST" action="/remove_domain" style="display:inline">
              <input type="hidden" name="domain" value="{{ row.domain }}"/>
              <button type="submit" class="btn-danger btn" style="padding:.3rem .7rem;font-size:.8rem">✕</button>
            </form>
          </td>
        </tr>
        {% else %}
        <tr><td colspan="5" style="color:var(--muted)">No domains found.</td></tr>
        {% endfor %}
      </table>
      <p style="color:var(--muted);font-size:.8rem;margin-top:.8rem">
        Showing {{ blacklist|length }} of {{ total_domains }} domains
        {% if not search %}
          &nbsp;|&nbsp; <a href="/?page={{ page+1 }}" style="color:var(--accent)">Next page →</a>
        {% endif %}
      </p>
    </div>
  </section>

  <!-- ── LOGS ── -->
  <section id="logs">
    <h2>📋 Recent Query Logs</h2>
    <div class="card">
      <table>
        <tr><th>Timestamp</th><th>Client IP</th><th>Domain</th><th>Type</th><th>Status</th></tr>
        {% for log in logs %}
        <tr>
          <td style="color:var(--muted);font-size:.8rem">{{ log.timestamp }}</td>
          <td>{{ log.client_ip }}</td>
          <td>{{ log.domain }}</td>
          <td>{{ log.query_type }}</td>
          <td>
            {% if log.blocked %}
              <span class="badge badge-blocked">BLOCKED</span>
            {% else %}
              <span class="badge badge-allowed">ALLOWED</span>
            {% endif %}
          </td>
        </tr>
        {% else %}
        <tr><td colspan="5" style="color:var(--muted)">No queries logged yet.</td></tr>
        {% endfor %}
      </table>
    </div>
  </section>

  <!-- ── THREAT FEEDS ── -->
  <section id="feeds">
    <h2>🔗 Threat Feed Integration</h2>
    <form method="POST" action="/update_feeds" style="margin-bottom:1rem">
      <button type="submit">⟳ Update All Feeds Now</button>
    </form>
    <div class="card">
      <table>
        <tr><th>Feed Name</th><th>Last Updated</th><th>Domains Added</th></tr>
        {% for feed in feeds %}
        <tr>
          <td>{{ feed.name }}</td>
          <td style="color:var(--muted)">{{ feed.last_updated or 'Never' }}</td>
          <td><span class="badge badge-allowed">{{ feed.domain_count }}</span></td>
        </tr>
        {% else %}
        <tr><td colspan="3" style="color:var(--muted)">No feeds registered.</td></tr>
        {% endfor %}
      </table>
    </div>
  </section>
</main>

<script>
const hourlyData = {{ hourly_json | safe }};
const labels = Array.from({length: 24}, (_, i) => String(i).padStart(2,'0') + ':00');
const counts = labels.map((_, i) => {
  const h = String(i).padStart(2,'0');
  const found = hourlyData.find(d => d.hour === h);
  return found ? found.count : 0;
});
new Chart(document.getElementById('hourlyChart'), {
  type: 'bar',
  data: {
    labels,
    datasets: [{
      label: 'Queries',
      data: counts,
      backgroundColor: '#e879a060',
      borderColor: '#e879a0',
      borderWidth: 1.5,
      borderRadius: 4,
    }]
  },
  options: {
    plugins: { legend: { display: false } },
    scales: {
      x: { ticks: { color: '#6c7086', font: { size: 10 } }, grid: { color: '#2e2e44' } },
      y: { ticks: { color: '#6c7086' }, grid: { color: '#2e2e44' } }
    }
  }
});
</script>
</body>
</html>
"""


# ─────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    import json
    page = int(request.args.get("page", 1))
    search = request.args.get("search", "").strip()

    stats = db.get_stats()
    logs = db.get_recent_logs(limit=50)
    feeds = db.get_feeds()

    if search:
        blacklist = db.search_blacklist(search)
        total_domains = len(blacklist)
    else:
        blacklist, total_domains = db.get_blacklist(page=page, per_page=30)

    return render_template_string(
        DASHBOARD_HTML,
        stats=stats,
        logs=logs,
        blacklist=blacklist,
        total_domains=total_domains,
        feeds=feeds,
        search=search,
        page=page,
        hourly_json=json.dumps(stats["hourly_queries"]),
    )


@app.route("/add_domain", methods=["POST"])
def add_domain():
    domain = request.form.get("domain", "").strip().lower()
    reason = request.form.get("reason", "manual").strip() or "manual"
    if not domain:
        flash("Domain cannot be empty.", "error")
        return redirect(url_for("index"))
    if db.add_domain(domain, reason=reason, source="dashboard"):
        flash(f"✓ '{domain}' added to blacklist.", "success")
    else:
        flash(f"'{domain}' is already blacklisted.", "error")
    return redirect(url_for("index") + "#blacklist")


@app.route("/remove_domain", methods=["POST"])
def remove_domain():
    domain = request.form.get("domain", "").strip()
    if db.remove_domain(domain):
        flash(f"✓ '{domain}' removed from blacklist.", "success")
    else:
        flash(f"'{domain}' not found in blacklist.", "error")
    return redirect(url_for("index") + "#blacklist")


@app.route("/update_feeds", methods=["POST"])
def update_feeds():
    def _run():
        feed_mgr.update_all_feeds()
    threading.Thread(target=_run, daemon=True).start()
    flash("✓ Threat feed update started in the background.", "success")
    return redirect(url_for("index") + "#feeds")


@app.route("/api/stats")
def api_stats():
    """JSON endpoint for stats (useful for external monitoring)."""
    return jsonify(db.get_stats())


@app.route("/api/logs")
def api_logs():
    limit = int(request.args.get("limit", 100))
    return jsonify(db.get_recent_logs(limit=limit))


if __name__ == "__main__":
    # Register default threat feeds
    for feed in [
        ("URLhaus Domains", "https://urlhaus.abuse.ch/downloads/hostfile/"),
        ("StevenBlack Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
    ]:
        db.add_feed(feed[0], feed[1])

    print("Starting Flask dashboard on http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
