"use client";

import { useEffect, useRef } from "react";

export function CrimsonWave() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const context = canvas?.getContext("2d", { alpha: true });
    if (!canvas || !context) return;

    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    let frame = 0;
    let raf = 0;
    let width = 0;
    let height = 0;
    let pointer = 0;
    let visible = true;
    let lastFrame = 0;

    const resize = () => {
      const bounds = canvas.getBoundingClientRect();
      width = bounds.width;
      height = bounds.height;
      const scale = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * scale);
      canvas.height = Math.round(height * scale);
      context.setTransform(scale, 0, 0, scale, 0, 0);
      draw();
    };

    const draw = () => {
      if (!width || !height) return;
      context.clearRect(0, 0, width, height);
      const time = reduceMotion.matches ? 0 : frame * 0.007;
      const left = width * 0.22;
      const span = width * 0.9;
      for (let line = 0; line < 85; line++) {
        const depth = line / 84;
        const gradient = context.createLinearGradient(left, 0, width, 0);
        gradient.addColorStop(0, "rgba(255,23,68,0)");
        gradient.addColorStop(0.28, `rgba(210,5,50,${0.08 + depth * 0.34})`);
        gradient.addColorStop(0.62, `rgba(255,48,85,${0.16 + depth * 0.68})`);
        gradient.addColorStop(1, "rgba(255,23,68,0)");
        context.strokeStyle = gradient;
        context.lineWidth = depth > 0.92 ? 1.5 : 0.8;
        context.shadowBlur = depth > 0.82 ? 10 : 0;
        context.shadowColor = "#ff1744";
        context.beginPath();
        for (let x = left; x <= left + span; x += 5) {
          const nx = (x - left) / span;
          const crest = Math.sin(nx * 14 - time + depth * 1.5) * (17 + 32 * nx);
          const fold = Math.sin(nx * 5.2 + depth * 4.6 + time * 0.3) * 28;
          const y = height * (0.44 + depth * 0.56) + crest + fold + Math.sin(nx * 8 + pointer) * 7;
          if (x === left) context.moveTo(x, y); else context.lineTo(x, y);
        }
        context.stroke();
      }
      context.shadowBlur = 0;
    };
    const animate = (timestamp: number) => {
      if (!reduceMotion.matches && visible && !document.hidden && timestamp - lastFrame >= 32) {
        frame++;
        draw();
        lastFrame = timestamp;
      }
      raf = requestAnimationFrame(animate);
    };
    const onMove = (event: PointerEvent) => {
      pointer = (event.clientX / window.innerWidth - 0.5) * 0.8;
    };
    const observer = new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; });
    observer.observe(canvas);
    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", onMove, { passive: true });
    resize();
    raf = requestAnimationFrame(animate);
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      window.removeEventListener("resize", resize);
      window.removeEventListener("pointermove", onMove);
    };
  }, []);

  return <canvas ref={canvasRef} className="crimson-wave" aria-hidden="true" />;
}
