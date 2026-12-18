import React from 'react';

interface KeePassLogoProps {
  readonly size?: number;
  readonly locked?: boolean;
  readonly className?: string;
}

/**
 * KeePassXC emerald-key emblem preserving the signature #6cac4d / #16a34a identity.
 */
export const KeePassLogo: React.FC<KeePassLogoProps> = ({
  size = 28,
  locked = false,
  className = '',
}) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    <defs>
      <linearGradient id="kpxcEmerald" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#6cac4d" />
        <stop offset="100%" stopColor="#16a34a" />
      </linearGradient>
    </defs>
    <circle cx="32" cy="32" r="30" fill="#2b332c" />
    <circle cx="32" cy="32" r="26.5" fill="url(#kpxcEmerald)" />
    <circle cx="32" cy="32" r="22.5" stroke="#f8faf8" strokeWidth="2.6" fill="none" opacity="0.95" />
    {/* Classic KeePassXC key silhouette */}
    <circle cx="32" cy="21" r="8.2" fill="#f8faf8" />
    <circle cx="32" cy="19.5" r="3.2" fill="url(#kpxcEmerald)" />
    <path
      d="M28.3 27.5H35.7V36L39.8 39.2L35.7 42.4V45.4L38.9 48.2L35.7 51L32 54.4L28.3 51V27.5Z"
      fill="#f8faf8"
    />
    <rect x="30.8" y="30.5" width="2.4" height="19" rx="1.2" fill="url(#kpxcEmerald)" opacity="0.72" />
    {locked && (
      <g>
        <circle cx="50" cy="50" r="11" fill="#142016" stroke="#f8faf8" strokeWidth="2" />
        <rect x="45.2" y="49.2" width="9.6" height="7.2" rx="1.6" fill="#fbbf24" />
        <path
          d="M47.3 49.2V47.3C47.3 45.8 48.5 44.6 50 44.6C51.5 44.6 52.7 45.8 52.7 47.3V49.2"
          stroke="#fbbf24"
          strokeWidth="1.9"
          strokeLinecap="round"
        />
      </g>
    )}
  </svg>
);
