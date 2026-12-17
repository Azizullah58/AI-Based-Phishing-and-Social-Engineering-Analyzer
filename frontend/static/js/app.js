
/* ==========================================================================
   AI-Based Phishing and Social Engineering Analyzer
   Shared Frontend Utilities & Result Renderer
   ========================================================================== */

(function (window) {
    'use strict';


    // Escape HTML
    function escapeHtml(value) {
        const div = document.createElement('div');
        div.textContent = value == null ? '' : String(value);
        return div.innerHTML;
    }

    // Risk Badge Class
    function getRiskBadgeClass(riskLevel) {
        const normalized = String(riskLevel || '').toLowerCase();
        if (normalized === 'high') return 'badge-high';
        if (normalized === 'medium') return 'badge-medium';
        if (normalized === 'low') return 'badge-low';
        return 'badge-neutral';
    }

    // Risk Label
    function formatRiskLabel(riskLevel) {
        const normalized = String(riskLevel || '').toLowerCase();
        if (normalized === 'high') return 'High Risk';
        if (normalized === 'medium') return 'Medium Risk';
        if (normalized === 'low') return 'Low Risk';
        return riskLevel || 'Unknown Risk';
    }

    // Prediction Label
    function formatPredictionLabel(prediction) {
        const normalized = String(prediction || '').toLowerCase();
        if (normalized === 'phishing') {
            return 'Likely Phishing / Suspicious';
        }
        if (
            normalized === 'normal' ||
            normalized === 'legitimate' ||
            normalized === 'benign' ||
            normalized === 'safe'
        ) {
            return 'No Strong Phishing Indicators Detected';
        }
        return prediction || 'Assessment Complete';
    }

    // Render Analysis Result
    function renderAnalysisResult(container, rawResponse) {
        if (!container) return;
        const data = rawResponse && rawResponse.data
            ? rawResponse.data
            : (rawResponse || {});
        // Backend Data
        const riskLevel = data.risk_level || 'Medium';
        const prediction = data.result || data.prediction || 'Assessment Complete';
        const confidence = typeof data.confidence === 'number'
            ? Math.round(data.confidence * 100) + '%'
            : null;
        const explanation = data.explanation || '';
        const indicators = Array.isArray(data.indicators)
            ? data.indicators
            : [];

        const recommendations = Array.isArray(data.recommendations)
            ? data.recommendations
            : [];

        const disclaimer = data.disclaimer ||
            'This result is an automated estimate, not a guarantee of safety. Always verify unexpected requests through trusted, official channels.';

        const timestamp = data.created_at || new Date().toLocaleString();

        // Indicators HTML
        const indicatorsHtml = indicators.length

            ? `<ul style="list-style: none; display: flex; flex-direction: column; gap: 0.65rem; margin-top: 0.5rem;">

                ${indicators.map(function (ind) {
                    if (typeof ind === 'string') {
                        return `
                            <li style="padding: 0.65rem 0.85rem; background: var(--bg-subtle); border: 1px solid var(--border-light); border-radius: var(--radius-sm); font-size: 0.9rem;">
                                ${escapeHtml(ind)}
                            </li>
                        `;
                    }
                    const title = ind.title || ind.code || 'Detected Indicator';
                    const desc = ind.explanation || ind.description || '';
                    return `
                        <li style="padding: 0.75rem 0.9rem; background: var(--bg-subtle); border: 1px solid var(--border-light); border-radius: var(--radius-sm);">

                            <div style="font-weight: 600; font-size: 0.9rem; color: var(--text-primary);">
                                ${escapeHtml(title)}
                            </div>
                            ${desc ? `
                                <div style="font-size: 0.85rem; color: var(--text-secondary); margin-top: 0.2rem;">
                                    ${escapeHtml(desc)}
                                </div>
                            ` : ''}

                        </li>
                    `;

                }).join('')}

            </ul>`

            : `<p style="font-size: 0.9rem; color: var(--text-secondary); margin-top: 0.35rem;">
                No specific high-risk warning indicators were flagged in this submission.
            </p>`;


        // Recommendations HTML
        const recommendationsHtml = recommendations.length

            ? `<ul style="padding-left: 1.25rem; display: flex; flex-direction: column; gap: 0.45rem; margin-top: 0.5rem; font-size: 0.9rem; color: var(--text-primary);">

                ${recommendations.map(function (rec) {
                    return `<li>${escapeHtml(rec)}</li>`;
                }).join('')}

            </ul>`

            : `<p style="font-size: 0.9rem; color: var(--text-secondary); margin-top: 0.35rem;">
                Continue practicing standard verification before clicking links or sharing credentials.
            </p>`;


        // Result Card
        container.innerHTML = `

            <div class="card" style="margin-top: 1.75rem;">

                <div class="card-header">

                    <div>

                        <div style="font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-secondary); font-weight: 600;">
                            Analysis Assessment
                        </div>

                        <h2 class="card-title" style="margin-top: 0.2rem;">
                            ${escapeHtml(formatPredictionLabel(prediction))}
                        </h2>

                    </div>


                    <div style="display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap;">

                        ${confidence ? `
                            <span class="badge badge-neutral">
                                Model Score: ${escapeHtml(confidence)}
                            </span>
                        ` : ''}

                        <span class="badge ${getRiskBadgeClass(riskLevel)}">
                            ${escapeHtml(formatRiskLabel(riskLevel))}
                        </span>

                    </div>

                </div>


                ${explanation ? `

                    <div style="margin-bottom: 1.25rem;">

                        <h3 style="font-size: 0.92rem; font-weight: 600; margin-bottom: 0.3rem;">
                            Summary Explanation
                        </h3>

                        <p style="font-size: 0.92rem; color: var(--text-secondary);">
                            ${escapeHtml(explanation)}
                        </p>

                    </div>

                ` : ''}
                <div class="grid-2" style="margin-bottom: 1.25rem;">
                    <div>
                        <h3 style="font-size: 0.92rem; font-weight: 600;">
                            Detected Indicators
                        </h3>
                        ${indicatorsHtml}
                    </div>
                    <div>
                        <h3 style="font-size: 0.92rem; font-weight: 600;">
                            Recommended Safety Actions
                        </h3>
                        ${recommendationsHtml}
                    </div>
                </div>
                <div class="disclaimer-box" style="margin-bottom: 0.85rem;">
                    <strong>Limitation Notice:</strong>
                    ${escapeHtml(disclaimer)}
                </div>
                <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.75rem; font-size: 0.8rem; color: var(--text-muted);">
                    <span>
                        Analyzed: ${escapeHtml(timestamp)}
                    </span>
                    <a href="/history" style="font-weight: 500;">
                        View in Analysis History
                    </a>
                </div>
            </div>
        `;

        // Show Result
        container.style.display = 'block';
        container.scrollIntoView({
            behavior: 'smooth',
            block: 'nearest'
        });

    }
    // Public Functions
    window.PhishGuardUI = {
        escapeHtml: escapeHtml,
        getRiskBadgeClass: getRiskBadgeClass,
        formatRiskLabel: formatRiskLabel,
        renderAnalysisResult: renderAnalysisResult
    };
})(window);
