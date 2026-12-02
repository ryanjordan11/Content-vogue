import { useState } from 'react';
import { CreditCard, Lock, X } from 'lucide-react';
import { apiFetch, type Capabilities, type VaultEdition } from '../lib/api';

interface CheckoutModalProps {
  edition: VaultEdition;
  token: string;
  capabilities: Capabilities | null;
  onSuccess: () => void;
  onClose: () => void;
}

export function CheckoutModal({
  edition,
  token,
  capabilities,
  onSuccess,
  onClose,
}: CheckoutModalProps) {
  const [loading, setLoading] = useState<'stripe' | 'paypal' | 'confirm' | null>(null);
  const [sandboxOrder, setSandboxOrder] = useState<{
    provider: 'STRIPE' | 'PAYPAL';
    providerOrderId: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleStripe() {
    setLoading('stripe');
    setError(null);
    try {
      const data = await apiFetch<{
        mode: 'live' | 'sandbox';
        checkoutUrl?: string;
        providerOrderId?: string;
      }>(
        '/api/payments/stripe/checkout',
        { method: 'POST', body: JSON.stringify({ assetId: edition.id }) },
        token
      );
      if (data.mode === 'live' && data.checkoutUrl) {
        window.location.assign(data.checkoutUrl);
        return;
      }
      if (data.providerOrderId) {
        setSandboxOrder({ provider: 'STRIPE', providerOrderId: data.providerOrderId });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start Stripe checkout.');
    } finally {
      setLoading(null);
    }
  }

  async function handlePayPal() {
    setLoading('paypal');
    setError(null);
    try {
      const created = await apiFetch<{
        mode: 'live' | 'sandbox';
        orderId: string;
        approveUrl?: string | null;
      }>(
        '/api/payments/paypal/create-order',
        { method: 'POST', body: JSON.stringify({ assetId: edition.id }) },
        token
      );
      if (created.mode === 'live') {
        await apiFetch(
          '/api/payments/paypal/capture-order',
          { method: 'POST', body: JSON.stringify({ orderId: created.orderId }) },
          token
        );
        onSuccess();
        return;
      }
      setSandboxOrder({ provider: 'PAYPAL', providerOrderId: created.orderId });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'PayPal order initialization failed.');
    } finally {
      setLoading(null);
    }
  }

  async function confirmSandboxSettlement() {
    if (!sandboxOrder) return;
    setLoading('confirm');
    setError(null);
    try {
      await apiFetch(
        '/api/payments/sandbox/confirm',
        {
          method: 'POST',
          body: JSON.stringify({ providerOrderId: sandboxOrder.providerOrderId }),
        },
        token
      );
      onSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to settle sandbox order.');
    } finally {
      setLoading(null);
    }
  }

  const isSandboxMode = !capabilities?.stripeConfigured || !capabilities?.paypalConfigured;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-lg border border-white/15 bg-[#141418] p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div>
            <p className="text-xs text-[#C8A45D]">Private Acquisition</p>
            <h3 className="mt-1 font-serif text-2xl font-medium text-[#F4F1EA]">
              {edition.title}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close checkout"
            className="rounded p-1.5 text-[#A8A49B] hover:text-[#F4F1EA]"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="my-5 border-y border-white/10 py-4">
          <div className="flex items-center justify-between text-sm">
            <span className="text-[#A8A49B]">Encrypted Edition License</span>
            <span className="tabular-nums font-mono text-lg text-[#C8A45D]">
              ${(edition.priceCents / 100).toFixed(2)} USD
            </span>
          </div>
          <p className="mt-2 flex items-center gap-1.5 text-xs text-[#A8A49B]">
            <Lock className="h-3.5 w-3.5 text-[#C8A45D]" />
            Decryption key is released automatically upon settlement.
          </p>
        </div>

        {isSandboxMode && (
          <p className="mb-4 rounded-md border border-white/10 bg-[#0B0B0D] px-3.5 py-2.5 text-xs leading-relaxed text-[#A8A49B]">
            Sandbox Checkout active: live Stripe and PayPal keys are not set in Secrets yet, so
            orders settle via the test fulfillment rail.
          </p>
        )}

        {error && (
          <p className="mb-4 rounded-md border border-[#A63A3A]/50 bg-[#A63A3A]/15 px-3.5 py-2.5 text-xs text-[#F4B4B4]">
            {error}
          </p>
        )}

        {sandboxOrder ? (
          <div className="space-y-3">
            <div className="rounded-md border border-[#C8A45D]/35 bg-[#0B0B0D] p-3.5 text-xs">
              <p className="text-[#F4F1EA]">
                Pending {sandboxOrder.provider} Sandbox Order
              </p>
              <p className="tabular-nums mt-1 truncate font-mono text-[#A8A49B]">
                {sandboxOrder.providerOrderId}
              </p>
            </div>
            <button
              type="button"
              onClick={confirmSandboxSettlement}
              disabled={loading !== null}
              className="w-full rounded-md bg-[#C8A45D] px-5 py-3 text-xs font-semibold text-[#0B0B0D] transition-colors hover:bg-[#DEC07C] disabled:opacity-50"
            >
              {loading === 'confirm' ? 'Settling & Granting Key...' : 'Complete Test Settlement'}
            </button>
          </div>
        ) : (
          <div className="space-y-3">
            <button
              type="button"
              onClick={handleStripe}
              disabled={loading !== null}
              className="flex w-full items-center justify-center gap-2 rounded-md bg-[#C8A45D] px-5 py-3 text-xs font-semibold text-[#0B0B0D] transition-colors hover:bg-[#DEC07C] disabled:opacity-50"
            >
              <CreditCard className="h-4 w-4" />
              {loading === 'stripe' ? 'Preparing Stripe...' : 'Acquire with Stripe'}
            </button>

            <button
              type="button"
              onClick={handlePayPal}
              disabled={loading !== null}
              className="flex w-full items-center justify-center gap-2 rounded-md border border-white/18 px-5 py-3 text-xs font-semibold text-[#F4F1EA] transition-colors hover:border-[#C8A45D] disabled:opacity-50"
            >
              {loading === 'paypal' ? 'Preparing PayPal...' : 'Acquire with PayPal'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
