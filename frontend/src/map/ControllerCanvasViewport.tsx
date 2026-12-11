import { Maximize2, Minus, Plus } from "lucide-react";
import {
  useCallback,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";

const MIN_ZOOM = 0.35;
const MAX_ZOOM = 2.5;
const ZOOM_STEP = 1.25;

export function ControllerCanvasViewport({
  children,
}: {
  children: ReactNode;
}) {
  const viewport = useRef<HTMLDivElement>(null);
  const layout = useRef<HTMLDivElement>(null);
  const pan = useRef<{ id: number; x: number; y: number }>();
  const zoomAnchor = useRef<{ x: number; y: number; px: number; py: number }>();
  const [width, setWidth] = useState(0);
  const [zoom, setZoom] = useState(1);
  const [panning, setPanning] = useState(false);

  useLayoutEffect(() => {
    const element = viewport.current!;
    const measure = () => setWidth(element.offsetWidth - 2);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useLayoutEffect(() => {
    const element = viewport.current!;
    if (!zoomAnchor.current) return;
    element.scrollLeft = zoomAnchor.current.x * zoom - zoomAnchor.current.px;
    element.scrollTop = zoomAnchor.current.y * zoom - zoomAnchor.current.py;
    zoomAnchor.current = undefined;
  }, [zoom]);

  const zoomTo = useCallback(
    (value: number, anchor?: { x: number; y: number }) => {
      const next = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, value));
      if (next === zoom) return;
      const element = viewport.current!;
      const px = anchor?.x ?? element.clientWidth / 2;
      const py = anchor?.y ?? element.clientHeight / 2;
      zoomAnchor.current = {
        x: (element.scrollLeft + px) / zoom,
        y: (element.scrollTop + py) / zoom,
        px,
        py,
      };
      setZoom(next);
    },
    [zoom],
  );

  useLayoutEffect(() => {
    const element = viewport.current!;
    function wheel(event: WheelEvent) {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const rect = element.getBoundingClientRect();
      zoomTo(zoom * Math.exp(-event.deltaY * 0.0025), {
        x: event.clientX - rect.left,
        y: event.clientY - rect.top,
      });
    }
    element.addEventListener("wheel", wheel, { passive: false });
    return () => element.removeEventListener("wheel", wheel);
  }, [zoom, zoomTo]);

  function fit() {
    const element = viewport.current!;
    const bounds = layout.current!.getBoundingClientRect();
    const next = Math.min(
      1,
      (element.clientWidth * zoom) / bounds.width,
      (element.clientHeight * zoom) / bounds.height,
    );
    zoomAnchor.current = undefined;
    setZoom(Math.max(MIN_ZOOM, next));
    element.scrollTo(0, 0);
  }

  return (
    <div className="controller-topology-canvas">
      <div
        ref={viewport}
        className="controller-topology-viewport"
        data-panning={panning || undefined}
        role="group"
        aria-label="Topology canvas"
        tabIndex={0}
        onPointerDown={(event) => {
          if (
            !event.isPrimary ||
            event.button !== 0 ||
            event.pointerType === "touch" ||
            (event.target as Element).closest("button, a")
          )
            return;
          pan.current = {
            id: event.pointerId,
            x: event.clientX,
            y: event.clientY,
          };
          event.preventDefault();
          event.currentTarget.setPointerCapture(event.pointerId);
          setPanning(true);
        }}
        onPointerMove={(event) => {
          const start = pan.current;
          if (start?.id !== event.pointerId) return;
          const view = event.currentTarget;
          view.scrollLeft += start.x - event.clientX;
          view.scrollTop += start.y - event.clientY;
          start.x = event.clientX;
          start.y = event.clientY;
        }}
        onLostPointerCapture={() => {
          pan.current = undefined;
          setPanning(false);
        }}
      >
        <div
          ref={layout}
          className="controller-topology-layout"
          style={{ width: width > 0 ? width : undefined, zoom }}
        >
          {children}
        </div>
      </div>
      <div
        className="controller-topology-zoom"
        role="group"
        aria-label="Topology zoom"
      >
        <button
          type="button"
          aria-label="Zoom out"
          onClick={() => zoomTo(zoom / ZOOM_STEP)}
          disabled={zoom <= MIN_ZOOM}
        >
          <Minus size={16} aria-hidden />
        </button>
        <output aria-label="Topology zoom level">
          {Math.round(zoom * 100)}%
        </output>
        <button
          type="button"
          aria-label="Zoom in"
          onClick={() => zoomTo(zoom * ZOOM_STEP)}
          disabled={zoom >= MAX_ZOOM}
        >
          <Plus size={16} aria-hidden />
        </button>
        <button type="button" aria-label="Fit topology to view" onClick={fit}>
          <Maximize2 size={16} aria-hidden />
        </button>
      </div>
    </div>
  );
}
