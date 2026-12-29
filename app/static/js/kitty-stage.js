/* OpsShield V2.0 — Interactive 3D Hello Kitty Companion (100% Offline Three.js + Blender GLB) */
import * as THREE from "three";
import { GLTFLoader } from "/static/vendor/three/GLTFLoader.js";
import { OrbitControls } from "/static/vendor/three/OrbitControls.js";

const ns = (window.OpsShield = window.OpsShield || {});

const GLB_URL = "/static/assets/hello_kitty_3d.glb?v=20261229-v27";
const FALLBACK_PNG_URL = "/static/assets/hello_kitty_fallback.png?v=20261229-v27";
const DEFAULT_CAM_POS = new THREE.Vector3(0.32, 0.35, 4.45);
const DEFAULT_TARGET = new THREE.Vector3(0, 0.02, 0);

let active = null; // { hostEl, renderer, scene, camera, controls, mixer, modelGroup, rafId, ro, playing, boostTimer, clock, onVis }

function setTipText(text) {
  const el = document.getElementById("kittyTipText");
  if (el && text) el.textContent = text;
}

function showFallback(hostEl, msg) {
  if (!hostEl) return;
  hostEl.innerHTML = `<img class="kitty-fallback-img" src="${FALLBACK_PNG_URL}" alt="Hello Kitty 3D 守护伴侣" />`;
  if (msg) setTipText(msg);
}

function isWebGLAvailable() {
  try {
    const canvas = document.createElement("canvas");
    return !!(window.WebGLRenderingContext && (canvas.getContext("webgl2") || canvas.getContext("webgl")));
  } catch (_) {
    return false;
  }
}

function unmount() {
  if (!active) return;
  const st = active;
  active = null;
  if (st.rafId) cancelAnimationFrame(st.rafId);
  if (st.ro) st.ro.disconnect();
  if (st.onVis) document.removeEventListener("visibilitychange", st.onVis);
  try {
    if (st.controls) st.controls.dispose();
    if (st.mixer) st.mixer.stopAllAction();
    if (st.renderer) {
      st.renderer.dispose();
      if (st.renderer.domElement && st.renderer.domElement.parentNode) {
        st.renderer.domElement.parentNode.removeChild(st.renderer.domElement);
      }
    }
  } catch (_) {}
}

function mount(hostEl, initialTip) {
  if (!hostEl) return;
  if (active && active.hostEl === hostEl && hostEl.querySelector("canvas")) {
    if (initialTip) setTipText(initialTip);
    return;
  }
  unmount();
  if (initialTip) setTipText(initialTip);

  if (!isWebGLAvailable()) {
    showFallback(hostEl, initialTip || "已切换高清透明静态伴侣（当前环境无 WebGL）");
    return;
  }

  const width = Math.max(hostEl.clientWidth || 320, 180);
  const height = Math.max(hostEl.clientHeight || 290, 180);

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: "high-performance",
    });
  } catch (_) {
    showFallback(hostEl, initialTip || "已切换高清透明静态伴侣");
    return;
  }

  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setSize(width, height, false);
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.15;
  renderer.domElement.className = "kitty-webgl-canvas";
  renderer.domElement.setAttribute("aria-label", "可拖动旋转的 3D Hello Kitty 守护伴侣");

  hostEl.innerHTML = `<div class="kitty-loading" id="kittyLoading">正在唤醒 Hello Kitty 3D…</div>`;
  hostEl.appendChild(renderer.domElement);

  const scene = new THREE.Scene();

  const camera = new THREE.PerspectiveCamera(34, width / height, 0.1, 100);
  camera.position.copy(DEFAULT_CAM_POS);

  // Crisp studio 3-point lighting with subtle pink rim accent (looks adorable in both Dark & Light)
  const hemi = new THREE.HemisphereLight(0xffffff, 0xf2dce8, 1.35);
  hemi.position.set(0, 6, 0);
  scene.add(hemi);

  const keyLight = new THREE.DirectionalLight(0xfff6f9, 1.75);
  keyLight.position.set(-3.2, 4.8, 5.2);
  scene.add(keyLight);

  const fillLight = new THREE.DirectionalLight(0xeef6ff, 0.95);
  fillLight.position.set(4.0, 2.2, 3.6);
  scene.add(fillLight);

  const rimLight = new THREE.DirectionalLight(0xffb6d5, 1.05);
  rimLight.position.set(0.4, 3.5, -4.5);
  scene.add(rimLight);

  const controls = new OrbitControls(camera, renderer.domElement);
  controls.target.copy(DEFAULT_TARGET);
  controls.enableDamping = true;
  controls.dampingFactor = 0.08;
  controls.enablePan = false;
  controls.minDistance = 2.8;
  controls.maxDistance = 8.5;
  controls.minPolarAngle = Math.PI * 0.22;
  controls.maxPolarAngle = Math.PI * 0.62;
  controls.update();

  const modelGroup = new THREE.Group();
  scene.add(modelGroup);

  const state = {
    hostEl,
    renderer,
    scene,
    camera,
    controls,
    mixer: null,
    modelGroup,
    rafId: 0,
    ro: null,
    playing: true,
    boostUntil: 0,
    spinVelocity: 0,
    clock: new THREE.Clock(),
    onVis: null,
  };
  active = state;

  const loader = new GLTFLoader();
  loader.load(
    GLB_URL,
    (gltf) => {
      if (active !== state) return;
      const loadingEl = hostEl.querySelector("#kittyLoading");
      if (loadingEl) loadingEl.remove();

      const root = gltf.scene;
      // Measure and normalize Hello Kitty to fill ~78% of viewport height nicely
      const box = new THREE.Box3().setFromObject(root);
      const size = box.getSize(new THREE.Vector3());
      const center = box.getCenter(new THREE.Vector3());
      const maxDim = Math.max(size.x, size.y, size.z, 0.001);
      const targetSize = 2.55;
      const scale = targetSize / maxDim;

      root.scale.setScalar(scale);
      root.position.set(-center.x * scale, -center.y * scale - 0.04, -center.z * scale);
      modelGroup.add(root);

      // Gentle polish on exported materials for balanced glossy vinyl look
      root.traverse((obj) => {
        if (obj.isMesh && obj.material) {
          const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
          mats.forEach((m) => {
            if ("envMapIntensity" in m) m.envMapIntensity = 0.85;
            m.needsUpdate = true;
          });
        }
      });

      if (gltf.animations && gltf.animations.length > 0) {
        const mixer = new THREE.AnimationMixer(root);
        gltf.animations.forEach((clip) => {
          const action = mixer.clipAction(clip);
          action.setLoop(THREE.LoopRepeat, Infinity);
          action.play();
        });
        state.mixer = mixer;
      }

      controls.update();
      renderer.render(scene, camera);
    },
    undefined,
    () => {
      if (active !== state) return;
      showFallback(hostEl, initialTip || "3D 模型加载失败，已切换静态伴侣");
    }
  );

  const resize = () => {
    if (active !== state) return;
    const w = Math.max(hostEl.clientWidth || 320, 160);
    const h = Math.max(hostEl.clientHeight || 290, 160);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h, false);
  };
  if (window.ResizeObserver) {
    state.ro = new ResizeObserver(resize);
    state.ro.observe(hostEl);
  }

  state.onVis = () => {
    if (!document.hidden && active === state) {
      state.clock.getDelta();
    }
  };
  document.addEventListener("visibilitychange", state.onVis);

  const animate = () => {
    if (active !== state) return;
    state.rafId = requestAnimationFrame(animate);
    if (document.hidden) return;

    const dt = Math.min(state.clock.getDelta(), 0.05);
    const now = performance.now();
    const boosted = now < state.boostUntil;

    if (state.mixer && state.playing) {
      state.mixer.update(dt * (boosted ? 2.0 : 1.0));
    }

    if (state.spinVelocity > 0.001) {
      modelGroup.rotation.y += state.spinVelocity * dt;
      state.spinVelocity *= Math.pow(0.08, dt);
    } else if (Math.abs(modelGroup.rotation.y) > 0.001 && !boosted) {
      // Gently ease back towards front orientation after greeting spin
      const mod = ((modelGroup.rotation.y + Math.PI) % (Math.PI * 2)) - Math.PI;
      modelGroup.rotation.y = mod * Math.pow(0.25, dt);
    }

    controls.update();
    renderer.render(scene, camera);
  };
  state.rafId = requestAnimationFrame(animate);
}

function pulseGreet(tipText) {
  if (tipText) setTipText(tipText);
  if (!active) return;
  active.boostUntil = performance.now() + 1200;
  active.spinVelocity = 2.6;
  if (!active.playing) {
    active.playing = true;
    const btn = document.getElementById("btnKittyPlay");
    if (btn) btn.textContent = "暂停";
  }
}

function togglePlay() {
  if (!active) return false;
  active.playing = !active.playing;
  const btn = document.getElementById("btnKittyPlay");
  if (btn) btn.textContent = active.playing ? "暂停" : "播放";
  setTipText(active.playing ? "Hello Kitty 正在开心挥手陪你修漏洞～" : "动作已暂停（仍可拖动 360° 旋转查看）");
  return active.playing;
}

function resetView() {
  if (!active) return;
  active.camera.position.copy(DEFAULT_CAM_POS);
  active.controls.target.copy(DEFAULT_TARGET);
  active.modelGroup.rotation.set(0, 0, 0);
  active.spinVelocity = 0;
  active.controls.update();
  setTipText("视角已归位，继续安心修复吧～");
}

ns.kittyStage = { mount, unmount, pulseGreet, togglePlay, resetView, setTipText };
