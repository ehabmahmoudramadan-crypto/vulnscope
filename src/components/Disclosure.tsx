import { useState } from 'react';
import type { ReactNode } from 'react';

export default function Disclosure({
  title,
  meta,
  defaultOpen,
  children,
}: {
  title: string;
  meta?: ReactNode;
  defaultOpen?: boolean;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(Boolean(defaultOpen));
  return (
    <section className={`disc${open ? ' is-open' : ''}`}>
      <button type="button" className="disc-head" onClick={() => setOpen((value) => !value)} aria-expanded={open}>
        <span className="disc-chev" aria-hidden="true" />
        <span className="disc-title">{title}</span>
        {meta ? <span className="disc-meta">{meta}</span> : null}
      </button>
      {open ? <div className="disc-body">{children}</div> : null}
    </section>
  );
}
