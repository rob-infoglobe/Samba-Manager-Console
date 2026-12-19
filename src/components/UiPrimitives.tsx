import React, { useEffect } from 'react';
import { AlertCircle, Check, Copy, X } from 'lucide-react';

export function Button({
  children,
  variant = 'secondary',
  size = 'md',
  className = '',
  type = 'button',
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: 'sm' | 'md';
}) {
  const base =
    'inline-flex items-center justify-center gap-2 font-medium whitespace-nowrap shrink-0 rounded-md transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer';
  const sizes = {
    sm: 'px-3 py-1.5 text-xs min-h-[34px]',
    md: 'px-4 py-2 text-sm min-h-[40px]',
  };
  const variants = {
    primary: 'bg-[#0066CC] text-white hover:bg-[#0052A3]',
    secondary: 'bg-white text-[#0F172A] border border-[#CBD5E1] hover:bg-[#F8FAFC]',
    danger: 'bg-[#B91C1C] text-white hover:bg-[#991B1B]',
    ghost: 'bg-transparent text-[#475569] hover:text-[#0F172A] hover:bg-[#F1F5F9]',
  };
  return (
    <button type={type} className={`${base} ${sizes[size]} ${variants[variant]} ${className}`} {...rest}>
      {children}
    </button>
  );
}

export function Field({
  label,
  hint,
  error,
  children,
  required,
}: {
  label: string;
  hint?: string;
  error?: string;
  children: React.ReactNode;
  required?: boolean;
}) {
  return (
    <div className="space-y-1.5">
      <label className="block text-[13px] font-medium text-[#0F172A]">
        {label}
        {required ? <span className="text-[#B91C1C] ml-0.5">*</span> : null}
      </label>
      {children}
      {error ? (
        <p className="text-xs text-[#B91C1C]">{error}</p>
      ) : hint ? (
        <p className="text-xs text-[#64748B]">{hint}</p>
      ) : null}
    </div>
  );
}

export const inputCls =
  'w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-2 text-sm text-[#0F172A] placeholder:text-[#94A3B8] focus:border-[#0066CC] focus:outline-none focus:ring-2 focus:ring-[#0066CC]/15 min-h-[40px]';

export const monoInputCls = `${inputCls} font-mono text-[13px]`;

export function StatusText({
  tone,
  children,
}: {
  tone: 'ok' | 'warn' | 'danger' | 'neutral' | 'accent';
  children: React.ReactNode;
}) {
  const colors = {
    ok: 'text-[#15803D]',
    warn: 'text-[#B45309]',
    danger: 'text-[#B91C1C]',
    neutral: 'text-[#475569]',
    accent: 'text-[#0066CC]',
  };
  return <span className={`font-medium ${colors[tone]}`}>{children}</span>;
}

export function NoticeBanner({
  tone,
  title,
  children,
  onDismiss,
}: {
  tone: 'info' | 'success' | 'warning' | 'error';
  title?: string;
  children: React.ReactNode;
  onDismiss?: () => void;
}) {
  const styles = {
    info: 'bg-[#EBF4FF] border-[#BFDBFE] text-[#1E3A5F]',
    success: 'bg-[#F0FDF4] border-[#BBF7D0] text-[#14532D]',
    warning: 'bg-[#FFFBEB] border-[#FDE68A] text-[#78350F]',
    error: 'bg-[#FEF2F2] border-[#FECACA] text-[#7F1D1D]',
  };
  return (
    <div className={`flex items-start justify-between gap-3 rounded-md border px-4 py-3 text-sm ${styles[tone]}`}>
      <div className="flex items-start gap-2.5 min-w-0">
        {tone === 'error' || tone === 'warning' ? (
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
        ) : null}
        <div className="min-w-0">
          {title ? <p className="font-semibold mb-0.5">{title}</p> : null}
          <div className="text-[13px] leading-relaxed">{children}</div>
        </div>
      </div>
      {onDismiss ? (
        <button
          type="button"
          onClick={onDismiss}
          className="text-current opacity-70 hover:opacity-100 p-1 rounded cursor-pointer"
          aria-label="Dismiss notice"
        >
          <X className="h-4 w-4" />
        </button>
      ) : null}
    </div>
  );
}

export function CommandPreview({ command, label = 'Command preview' }: { command: string; label?: string }) {
  const [copied, setCopied] = React.useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // clipboard unavailable
    }
  };

  return (
    <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] overflow-hidden">
      <div className="flex items-center justify-between gap-3 border-b border-[#E2E8F0] px-3 py-1.5">
        <span className="text-xs font-medium text-[#475569]">{label}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 text-xs font-medium text-[#475569] hover:text-[#0F172A] cursor-pointer whitespace-nowrap shrink-0"
        >
          {copied ? <Check className="h-3.5 w-3.5 text-[#15803D]" /> : <Copy className="h-3.5 w-3.5" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="p-3 text-xs font-mono text-[#0F172A] overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
        {command}
      </pre>
    </div>
  );
}

export function Drawer({
  open,
  title,
  subtitle,
  onClose,
  children,
  footer,
  widthClass = 'max-w-2xl',
}: {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
  footer?: React.ReactNode;
  widthClass?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-[#0F172A]/25" onClick={onClose} aria-hidden="true" />
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className={`relative z-10 flex h-full w-full ${widthClass} flex-col bg-white border-l border-[#E2E8F0] shadow-xl`}
      >
        <div className="flex items-start justify-between gap-4 border-b border-[#E2E8F0] px-6 py-4">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold text-[#0F172A] truncate">{title}</h2>
            {subtitle ? <p className="mt-0.5 text-xs text-[#64748B] truncate font-mono">{subtitle}</p> : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A] cursor-pointer"
            aria-label="Close panel"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
        {footer ? (
          <div className="flex items-center justify-end gap-3 border-t border-[#E2E8F0] bg-[#F9FAFB] px-6 py-3.5">
            {footer}
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function ConfirmModal({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  expectedText,
  onConfirm,
  onCancel,
  busy = false,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  expectedText?: string;
  onConfirm: () => void;
  onCancel: () => void;
  busy?: boolean;
}) {
  const [typed, setTyped] = React.useState('');

  useEffect(() => {
    if (open) setTyped('');
  }, [open]);

  if (!open) return null;
  const disabled = busy || (expectedText ? typed.trim().toUpperCase() !== expectedText.toUpperCase() : false);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-[#0F172A]/30" onClick={onCancel} aria-hidden="true" />
      <div role="dialog" aria-modal="true" className="relative z-10 w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white p-6 shadow-xl">
        <h3 className="text-base font-semibold text-[#0F172A]">{title}</h3>
        <p className="mt-2 text-sm text-[#475569] leading-relaxed">{description}</p>
        {expectedText ? (
          <div className="mt-4">
            <Field label={`Type ${expectedText} to confirm`}>
              <input
                type="text"
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
                className={monoInputCls}
                placeholder={expectedText}
                autoFocus
              />
            </Field>
          </div>
        ) : null}
        <div className="mt-6 flex items-center justify-end gap-2.5">
          <Button variant="secondary" onClick={onCancel} disabled={busy}>
            Cancel
          </Button>
          <Button variant="danger" onClick={onConfirm} disabled={disabled}>
            {busy ? 'Working...' : confirmLabel}
          </Button>
        </div>
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="rounded-lg border border-[#E2E8F0] bg-white px-6 py-12 text-center">
      <h3 className="text-base font-semibold text-[#0F172A]">{title}</h3>
      <p className="mx-auto mt-1.5 max-w-md text-sm text-[#64748B]">{description}</p>
      {action ? <div className="mt-5 flex justify-center">{action}</div> : null}
    </div>
  );
}

export function ToggleSwitch({
  checked,
  onChange,
  label,
  description,
  disabled,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  description?: string;
  disabled?: boolean;
}) {
  return (
    <label className={`flex items-start justify-between gap-4 py-2 ${disabled ? 'opacity-60' : 'cursor-pointer'}`}>
      <div className="min-w-0">
        <span className="block text-sm font-medium text-[#0F172A]">{label}</span>
        {description ? <span className="block text-xs text-[#64748B] mt-0.5">{description}</span> : null}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={`relative mt-0.5 inline-flex h-5 w-9 shrink-0 rounded-full border border-transparent transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 ${
          checked ? 'bg-[#0066CC]' : 'bg-[#CBD5E1]'
        }`}
      >
        <span
          className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform duration-150 ${
            checked ? 'translate-x-4' : 'translate-x-0.5'
          } mt-[1px]`}
        />
      </button>
    </label>
  );
}
