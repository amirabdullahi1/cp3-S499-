"use client";

import { useEffect, useRef, useState } from "react";

/**
 * Polarity straight from the DOM attribute rather than from React state.
 *
 * The boot script stamps `data-theme` before first paint, so this is correct
 * on the very first frame. Going through the store instead meant the canvas
 * initialised from the hydration snapshot — always "dark", since the server
 * cannot know the stored choice — and a light-mode reader got the dark fog.
 * A MutationObserver picks up the toggle.
 */
function useDocumentTheme(): "light" | "dark" {
  const [theme, setTheme] = useState<"light" | "dark">("dark");
  useEffect(() => {
    const read = () =>
      setTheme(document.documentElement.dataset.theme === "light" ? "light" : "dark");
    read();
    const mo = new MutationObserver(read);
    mo.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
    return () => mo.disconnect();
  }, []);
  return theme;
}

/**
 * Animated WebGL fog/smoke backdrop. Renders a full-screen canvas; mount it in a
 * fixed, behind-content container at low opacity for atmosphere. The brightest
 * parts of the noise are tinted with `smokeColor`.
 *
 * Standalone (no shadcn required): plain Tailwind + TypeScript + WebGL2.
 */

const fragmentShaderSource = `#version 300 es
precision highp float;
out vec4 O;
uniform float time;
uniform vec2 resolution;
uniform vec3 u_color;
uniform float u_invert; // 1.0 = paint the plumes as ink on paper
uniform vec3 u_ink;     // per-channel absorption of that ink
uniform vec3 u_paper;   // the page ground the ink is laid onto

#define FC gl_FragCoord.xy
#define R resolution
#define T (time+660.)

float rnd(vec2 p){p=fract(p*vec2(12.9898,78.233));p+=dot(p,p+34.56);return fract(p.x*p.y);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p),u=f*f*(3.-2.*f);return mix(mix(rnd(i),rnd(i+vec2(1,0)),u.x),mix(rnd(i+vec2(0,1)),rnd(i+1.),u.x),u.y);}
float fbm(vec2 p){float t=.0,a=1.;for(int i=0;i<5;i++){t+=a*noise(p);p*=mat2(1,-1.2,.2,1.2)*2.;a*=.5;}return t;}

void main(){
  vec2 uv=(FC-.5*R)/R.y;
  vec3 col=vec3(1);
  uv.x+=.25;
  uv*=vec2(2,1);

  float n=fbm(uv*.28-vec2(T*.01,0));
  n=noise(uv*3.+n*2.);

  col.r-=fbm(uv+vec2(0,T*.015)+n);
  col.g-=fbm(uv*1.003+vec2(0,T*.015)+n+.003);
  col.b-=fbm(uv*1.006+vec2(0,T*.015)+n+.006);

  col=mix(col, u_color, dot(col,vec3(.21,.71,.07)));

  // Lift saturation/contrast a touch so the plumes read as vivid as the source.
  float l=dot(col,vec3(.299,.587,.114));
  col=mix(vec3(l),col,1.35);

  if(u_invert>.5){
    // Subtractive ink, the way pigment behaves on paper: take the plume as a
    // per-channel quantity and remove it from white, absorbing red hard and
    // green/blue lightly, so what survives is teal.
    //
    // An earlier attempt collapsed the plume to a single luminance value and
    // ramped white->teal through it. That matched the dark side's tonal
    // spread on a meter but looked milky, because dark's richness comes from
    // r/g/b each carrying a slightly different fbm — separation a luminance
    // ramp discards. Working per channel keeps that marbling.
    // Subtract from the PAGE colour, not from white. The frame then needs no
    // transparency at all: its un-inked areas already are the page, so it can
    // run opaque and the ink lands at full strength. Compositing a light fog
    // over a light page at 62% was itself the white veil — it pulled every
    // plume back toward the ground and flattened the marbling.
    vec3 ink=(vec3(1)-col)*u_ink;
    col=clamp(u_paper-ink,0.,1.);
    // No fade-in on paper. The dark side ramps up from near-black, which
    // reads as the fog gathering out of the void; the same ramp on light
    // starts at the paper colour, so for ten seconds it looks like a white
    // sheet slowly lifting off the smoke. The ink is simply there from the
    // first frame instead.
  } else {
    col=mix(vec3(.05),col,min(time*.1,1.));
    col=clamp(col,.02,1.);
  }
  O=vec4(col,1);
}`;

const vertexShaderSource = `#version 300 es
precision highp float;
in vec4 position;
void main(){gl_Position=position;}`;

/** Per-channel absorption of the light-mode ink. Red is removed hardest,
 * which is what leaves teal behind; green and blue are held back so the plumes
 * keep tonal range instead of saturating into one flat band.
 *
 * Bounded by PAPER: at 0.82 the densest plumes subtracted past zero and
 * clamped to near-black (measured rgb(0,77,69) in the left gutter), which is
 * how a "light" fog ended up looking like the dark one. Each channel now stays
 * below its paper value, so the darkest plume lands on a mid teal. */
const INK: [number, number, number] = [0.42, 0.27, 0.29];

/** --color-bg for the light theme, normalised. The fog paints onto this so its
 * clean areas are indistinguishable from the page behind it. */
const PAPER: [number, number, number] = [231 / 255, 236 / 255, 243 / 255];

const hexToRgb = (hex: string): [number, number, number] => {
  const m = /^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(hex);
  return m
    ? [
        parseInt(m[1], 16) / 255,
        parseInt(m[2], 16) / 255,
        parseInt(m[3], 16) / 255,
      ]
    : [0.2, 0.85, 0.78];
};

export function SmokeBackground({
  smokeColor,
  theme,
}: {
  smokeColor?: string;
  theme?: "light" | "dark";
}) {
  // Read the polarity here rather than taking it from the root layout: that is
  // a Server Component and cannot know the user's stored choice. The prop
  // stays as an override for tests.
  const resolved = useDocumentTheme();
  const light = (theme ?? resolved) === "light";
  const tint = smokeColor ?? "#1f6f66";
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const gl = canvas.getContext("webgl2");
    if (!gl) return; // WebGL2 unsupported — backdrop just stays the CSS background.

    const compile = (type: number, src: string) => {
      const sh = gl.createShader(type)!;
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      return sh;
    };
    const program = gl.createProgram()!;
    gl.attachShader(program, compile(gl.VERTEX_SHADER, vertexShaderSource));
    gl.attachShader(program, compile(gl.FRAGMENT_SHADER, fragmentShaderSource));
    gl.linkProgram(program);
    gl.useProgram(program);

    const buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, 1, -1, -1, 1, 1, 1, -1]),
      gl.STATIC_DRAW,
    );
    const pos = gl.getAttribLocation(program, "position");
    gl.enableVertexAttribArray(pos);
    gl.vertexAttribPointer(pos, 2, gl.FLOAT, false, 0, 0);

    const uRes = gl.getUniformLocation(program, "resolution");
    const uTime = gl.getUniformLocation(program, "time");
    const uColor = gl.getUniformLocation(program, "u_color");
    const uInvert = gl.getUniformLocation(program, "u_invert");
    const uInk = gl.getUniformLocation(program, "u_ink");
    const uPaper = gl.getUniformLocation(program, "u_paper");
    const color = hexToRgb(tint);

    const resize = () => {
      const dpr = Math.min(2, Math.max(1, window.devicePixelRatio));
      canvas.width = window.innerWidth * dpr;
      canvas.height = window.innerHeight * dpr;
      gl.viewport(0, 0, canvas.width, canvas.height);
    };
    resize();
    window.addEventListener("resize", resize);

    const draw = (now: number) => {
      gl.useProgram(program);
      gl.uniform2f(uRes, canvas.width, canvas.height);
      gl.uniform1f(uTime, now * 1e-3);
      gl.uniform3fv(uColor, color);
      gl.uniform1f(uInvert, light ? 1 : 0);
      gl.uniform3fv(uInk, INK);
      gl.uniform3fv(uPaper, PAPER);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    };

    // Respect prefers-reduced-motion: render a single static frame, no loop.
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let raf = 0;
    if (reduce) {
      draw(8000);
    } else {
      const loop = (now: number) => {
        draw(now);
        raf = requestAnimationFrame(loop);
      };
      raf = requestAnimationFrame(loop);
    }

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
      gl.deleteProgram(program);
    };
  }, [tint, light]);

  return <canvas ref={canvasRef} className="block h-full w-full" aria-hidden />;
}
