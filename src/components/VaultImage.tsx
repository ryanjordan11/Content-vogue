import { useState } from 'react';
import { Lock } from 'lucide-react';

interface VaultImageProps {
  src: string;
  alt: string;
  className?: string;
}

export function VaultImage({ src, alt, className = '' }: VaultImageProps) {
  const [failed, setFailed] = useState(false);

  if (failed || !src) {
    return (
      <div
        className={`flex flex-col items-center justify-center bg-gradient-to-br from-[#1A1A20] via-[#121216] to-[#0B0B0D] p-6 text-center ${className}`}
        role="img"
        aria-label={alt}
      >
        <Lock className="h-6 w-6 text-[#C8A45D]/70" strokeWidth={1.5} />
        <p className="mt-3 max-w-[18rem] font-serif text-base text-[#F4F1EA]/80">{alt}</p>
      </div>
    );
  }

  return (
    <img
      src={src}
      alt={alt}
      referrerPolicy="no-referrer"
      onError={() => setFailed(true)}
      className={className}
    />
  );
}
