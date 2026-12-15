import React from "react";

export const IberiaFibraLogo: React.FC = () => (
  <svg width="168" height="32" viewBox="0 0 168 32" fill="none" aria-label="IberiaFibra Telecom">
    <rect x="0" y="2" width="28" height="28" rx="7" fill="#0176D3" />
    <path
      d="M7 21C10.5 14 15.5 10.5 22 9M9 24C13 18.5 17 15.5 22 14.5"
      stroke="#FFFFFF"
      strokeWidth="2.4"
      strokeLinecap="round"
    />
    <circle cx="21.5" cy="9.5" r="2.2" fill="#38BDF8" />
    <text x="36" y="16" fill="#FFFFFF" fontFamily="system-ui, sans-serif" fontWeight="700" fontSize="13.5">
      IberiaFibra
    </text>
    <text x="36" y="26" fill="#93C5FD" fontFamily="system-ui, sans-serif" fontWeight="600" fontSize="9.5" letterSpacing="0.08em">
      SERVICE CLOUD CONSOLE
    </text>
  </svg>
);

export const SalesforceAgentforceBadge: React.FC = () => (
  <div className="sf-cloud-badge" title="Salesforce Agentforce + Google ADK Enterprise Architecture">
    <svg width="26" height="18" viewBox="0 0 36 25" fill="none" aria-hidden="true">
      <path
        d="M14.8 4.4C16.1 3.1 17.9 2.3 19.9 2.3C23.5 2.3 26.5 4.9 27.1 8.4C27.8 8.1 28.6 7.9 29.4 7.9C32.7 7.9 35.4 10.6 35.4 13.9C35.4 17.2 32.7 19.9 29.4 19.9H8.2C4.2 19.9 1 16.7 1 12.7C1 9.1 3.6 6.1 7.1 5.6C8.4 3.2 11 1.6 13.9 1.6C14.2 1.6 14.5 1.6 14.8 4.4Z"
        fill="#00A1E0"
      />
    </svg>
    <span>Agentforce + ADK Runtime</span>
  </div>
);