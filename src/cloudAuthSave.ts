import {
  ConfirmationResult,
  RecaptchaVerifier,
  User,
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  sendEmailVerification,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPhoneNumber,
  signInWithPopup,
  signOut,
  updateProfile,
} from 'firebase/auth';
import {
  Bytes,
  Timestamp,
  collection,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import {
  FIREBASE_PROJECT_ID,
  FIRESTORE_DATABASE_ID,
  auth,
  db,
  facebookProvider,
  googleProvider,
} from './firebase';
import { OperationType, handleFirestoreError } from './firestoreErrors';

// ==================== BLUEPRINT VALIDATION CONSTANTS ====================
const MAX_ID_LEN = 128;
const MAX_SLOT_ID_LEN = 64;
const MAX_DISPLAY_NAME_LEN = 80;
const MAX_SLOT_NAME_LEN = 80;
const MAX_TEAM_NAME_LEN = 80;
const MAX_TEAM_REGION_LEN = 16;
const MAX_PHASE_LEN = 32;
const MAX_CHUNK_BYTES = 450_000;
const MAX_CHUNKS = 20;
const MAX_TOTAL_BYTES = 10_000_000;
const ID_PATTERN = /^[a-zA-Z0-9_\-]+$/;
const ALLOWED_PROVIDERS = new Set(['google.com', 'facebook.com', 'apple.com', 'password', 'phone']);

const SLOT_DEFS = [
  { id: 'slot_auto', label: 'Tự Động Đồng Bộ (Auto)', isAuto: true },
  { id: 'slot_1', label: 'Ô Lưu Thủ Công 1', isAuto: false },
  { id: 'slot_2', label: 'Ô Lưu Thủ Công 2', isAuto: false },
  { id: 'slot_3', label: 'Ô Lưu Thủ Công 3', isAuto: false },
  { id: 'slot_4', label: 'Ô Lưu Thủ Công 4', isAuto: false },
] as const;

const PHASE_LABELS: Record<string, string> = {
  SPLIT1: 'Split 1',
  FIRST_STAND: 'First Stand',
  SPLIT2: 'Split 2',
  MSI: 'MSI',
  SPLIT3: 'Split 3',
  WORLDS: 'CKTG',
  OFFSEASON: 'Off-Season',
};

// ==================== TYPES ====================
interface UserProfileDoc {
  uid: string;
  displayName: string;
  autoCloudSync: boolean;
  activeSlotId: string;
  providers: string[];
  createdAt?: Timestamp;
  updatedAt?: Timestamp;
}

interface GameSaveSlotDoc {
  ownerId: string;
  slotId: string;
  slotName: string;
  teamId: string;
  teamName: string;
  teamRegion: string;
  season: number;
  week: number;
  day: number;
  phase: string;
  ovr: number;
  budget: number;
  trophiesCount: number;
  encoding: 'gzip-v1' | 'utf8-v1';
  chunkCount: number;
  totalBytes: number;
  saveVersion: number;
  createdAt?: Timestamp;
  updatedAt?: Timestamp;
}

interface GameSummary {
  teamId: string;
  teamName: string;
  teamRegion: string;
  season: number;
  week: number;
  day: number;
  phase: string;
  ovr: number;
  budget: number;
  trophiesCount: number;
}

interface GameBridgeApi {
  hasActiveGame: () => boolean;
  serializeGame: () => string | null;
  getGameSummary: () => GameSummary | null;
  applyLoadedGame: (rawJson: string) => boolean;
  toast: (msg: string, color?: string) => void;
}

declare global {
  interface Window {
    GameBridge?: GameBridgeApi;
    CloudAuth?: CloudAuthApi;
  }
}

export interface CloudAuthApi {
  openModal: (initialTab?: AuthTab) => void;
  closeModal: () => void;
  onLocalSave: (explicitNotify?: boolean) => void;
  quickCloudSave: () => Promise<void>;
  loadLatestCloudSave: () => Promise<void>;
  refreshUI: () => void;
}

type AuthTab = 'login' | 'register' | 'phone';

// ==================== MODULE STATE ====================
let authReady = false;
let currentUser: User | null = null;
let userProfile: UserProfileDoc | null = null;
let cloudSlots: Record<string, GameSaveSlotDoc> = {};
let isLoadingSlots = false;
let isSyncing = false;
let isAuthBusy = false;
let modalOpen = false;
let activeAuthTab: AuthTab = 'login';
let showForgotPassword = false;
let pendingResetEmail = '';
let authErrorMsg = '';
let authInfoMsg = '';
let showProviderConsoleHint = false;
let editingDisplayName = false;
let renamingSlotId: string | null = null;
let confirmingDeleteSlotId: string | null = null;
let confirmingLoadSlotId: string | null = null;
let lastSyncedHash = '';
let autoSyncTimer: ReturnType<typeof setTimeout> | null = null;
let lastSyncTimeMs = 0;

// Phone Auth (SMS OTP) state
let recaptchaVerifier: RecaptchaVerifier | null = null;
let phoneConfirmation: ConfirmationResult | null = null;
let pendingPhoneE164 = '';
let pendingPhoneCountryCode = '+84';
let pendingPhoneRaw = '';
let pendingPhoneCoachName = '';

// ==================== HELPERS ====================
function esc(s: unknown): string {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toast(msg: string, color = '#0AC8B9'): void {
  if (window.GameBridge?.toast) {
    window.GameBridge.toast(msg, color);
  }
}

function sanitizeText(raw: string, fallback: string, maxLen: number): string {
  const cleaned = String(raw || '').trim().replace(/\s+/g, ' ');
  const value = cleaned.length ? cleaned : fallback;
  return value.slice(0, maxLen);
}

function sanitizeId(raw: string, fallback: string, maxLen: number): string {
  const cleaned = String(raw || '')
    .trim()
    .replace(/[^a-zA-Z0-9_\-]/g, '_')
    .slice(0, maxLen);
  if (!cleaned || !ID_PATTERN.test(cleaned)) return fallback;
  return cleaned;
}

function clampInt(n: unknown, min: number, max: number, fallback: number): number {
  const num = Number(n);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.round(num)));
}

function clampNum(n: unknown, min: number, max: number, fallback: number): number {
  const num = Number(n);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, num));
}

function extractProviders(user: User): string[] {
  const set = new Set<string>();
  for (const p of user.providerData || []) {
    if (p?.providerId && ALLOWED_PROVIDERS.has(p.providerId)) {
      set.add(p.providerId);
    }
  }
  return Array.from(set).slice(0, 5);
}

function formatMoney(n: number): string {
  if (!Number.isFinite(n)) return '$0';
  const abs = Math.abs(n);
  const sign = n < 0 ? '-' : '';
  if (abs >= 1_000_000) return `${sign}$${(abs / 1_000_000).toFixed(2)}M`;
  if (abs >= 1_000) return `${sign}$${Math.round(abs / 1_000)}K`;
  return `${sign}$${Math.round(abs)}`;
}

function formatTimestamp(ts?: Timestamp): string {
  if (!ts) return 'Vừa xong';
  try {
    const d = ts.toDate();
    return d.toLocaleString('vi-VN', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return 'Vừa xong';
  }
}

function fastHash(str: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193);
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16)}_${(h2 >>> 0).toString(16)}_${str.length}`;
}

function getDisplayNameForUser(user: User): string {
  if (userProfile?.displayName) return userProfile.displayName;
  if (user.displayName && user.displayName.trim()) {
    return sanitizeText(user.displayName, 'HLV', MAX_DISPLAY_NAME_LEN);
  }
  if (user.email) {
    return sanitizeText(user.email.split('@')[0], 'HLV', MAX_DISPLAY_NAME_LEN);
  }
  if (user.phoneNumber) {
    const tail = user.phoneNumber.slice(-4);
    return sanitizeText(`HLV ${tail}`, 'Huấn Luyện Viên', MAX_DISPLAY_NAME_LEN);
  }
  return 'Huấn Luyện Viên';
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return 'HLV';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

function getProviderLabel(providerId: string): string {
  if (providerId === 'google.com') return 'Google';
  if (providerId === 'facebook.com') return 'Facebook';
  if (providerId === 'phone') return 'SĐT (SMS)';
  if (providerId === 'apple.com') return 'Apple';
  if (providerId === 'password') return 'Email';
  return providerId;
}

function normalizePhoneE164(countryCode: string, rawInput: string): string | null {
  const cleaned = String(rawInput || '').replace(/[\s\-().]/g, '');
  if (!cleaned) return null;
  let full = cleaned;
  if (!full.startsWith('+')) {
    const digitsOnly = full.replace(/^0+/, '');
    if (!/^\d+$/.test(digitsOnly)) return null;
    const cc = countryCode.startsWith('+') ? countryCode : `+${countryCode}`;
    full = `${cc}${digitsOnly}`;
  }
  if (!/^\+[1-9]\d{7,14}$/.test(full)) return null;
  return full;
}

function isQuotaError(err: unknown): { isQuota: boolean; isFreeTierMetric: boolean } {
  const msg = err instanceof Error ? err.message : String(err);
  const lower = msg.toLowerCase();
  const isQuota = lower.includes('quota exceeded') || lower.includes('resource-exhausted');
  const isFreeTierMetric = lower.includes('free daily') && lower.includes('free tier database');
  return { isQuota, isFreeTierMetric };
}

function getQuotaMessage(err: unknown): string {
  const { isFreeTierMetric } = isQuotaError(err);
  if (isFreeTierMetric) {
    const upgradeUrl = `https://console.firebase.google.com/project/${FIREBASE_PROJECT_ID}/firestore/databases/${FIRESTORE_DATABASE_ID}/data?openUpgradeDialog=true`;
    return `Đã vượt hạn mức miễn phí hàng ngày của Firestore (đặt lại vào nửa đêm giờ Pacific). Xem chi tiết hoặc nâng cấp tại: ${upgradeUrl}`;
  }
  return 'Đã đạt giới hạn hạn mức Firestore miễn phí trong ngày (sẽ tự đặt lại vào ngày mai). Tiến trình của bạn vẫn được lưu an toàn trên trình duyệt.';
}

function mapAuthError(err: unknown): { message: string; showConsoleHint: boolean } {
  const code = (err as { code?: string })?.code || '';
  const msg = err instanceof Error ? err.message : String(err);
  switch (code) {
    case 'auth/popup-closed-by-user':
    case 'auth/cancelled-popup-request':
      return { message: 'Bạn đã đóng cửa sổ đăng nhập trước khi hoàn tất.', showConsoleHint: false };
    case 'auth/popup-blocked':
      return {
        message: 'Trình duyệt đã chặn cửa sổ bật lên (popup). Hãy cho phép popup rồi thử lại.',
        showConsoleHint: false,
      };
    case 'auth/operation-not-allowed':
    case 'auth/configuration-not-found':
      return {
        message:
          'Phương thức đăng nhập này chưa được bật trong Firebase Console. Hiện tại Google đã sẵn sàng ngay; bạn có thể bật thêm Email/Mật khẩu, Facebook và Phone (SĐT) trong mục Authentication → Sign-in method.',
        showConsoleHint: true,
      };
    case 'auth/billing-not-enabled':
      return {
        message:
          'Firebase yêu cầu bật gói Blaze (hoặc thêm số điện thoại thử nghiệm trong Firebase Console → Authentication → Sign-in method → Phone) để gửi SMS OTP.',
        showConsoleHint: true,
      };
    case 'auth/invalid-phone-number':
      return {
        message: 'Số điện thoại không đúng định dạng. Vui lòng kiểm tra mã quốc gia và số điện thoại (VD: 0912345678).',
        showConsoleHint: false,
      };
    case 'auth/missing-phone-number':
      return { message: 'Vui lòng nhập số điện thoại của bạn.', showConsoleHint: false };
    case 'auth/invalid-verification-code':
      return {
        message: 'Mã xác thực OTP không chính xác. Vui lòng kiểm tra lại 6 chữ số trong tin nhắn SMS.',
        showConsoleHint: false,
      };
    case 'auth/code-expired':
      return {
        message: 'Mã OTP đã hết hạn. Vui lòng nhấn "Gửi lại mã OTP" để nhận mã mới.',
        showConsoleHint: false,
      };
    case 'auth/quota-exceeded':
      return {
        message: 'Đã vượt giới hạn gửi tin nhắn SMS OTP trong ngày của Firebase. Vui lòng thử lại sau hoặc dùng Google/Email.',
        showConsoleHint: false,
      };
    case 'auth/captcha-check-failed':
      return {
        message: 'Xác thực chống robot (reCAPTCHA) không thành công. Vui lòng thử lại.',
        showConsoleHint: false,
      };
    case 'auth/invalid-email':
      return { message: 'Địa chỉ email không hợp lệ.', showConsoleHint: false };
    case 'auth/user-disabled':
      return { message: 'Tài khoản này đã bị vô hiệu hóa.', showConsoleHint: false };
    case 'auth/user-not-found':
    case 'auth/wrong-password':
    case 'auth/invalid-credential':
      return { message: 'Email hoặc mật khẩu chưa chính xác.', showConsoleHint: false };
    case 'auth/email-already-in-use':
      return {
        message: 'Email này đã được đăng ký. Hãy chuyển sang tab Đăng Nhập hoặc dùng Google/Facebook.',
        showConsoleHint: false,
      };
    case 'auth/weak-password':
      return { message: 'Mật khẩu quá yếu. Vui lòng nhập ít nhất 6 ký tự.', showConsoleHint: false };
    case 'auth/too-many-requests':
      return {
        message: 'Quá nhiều lần thử liên tiếp. Vui lòng đợi vài phút rồi thử lại.',
        showConsoleHint: false,
      };
    case 'auth/account-exists-with-different-credential':
      return {
        message:
          'Tài khoản này đã liên kết với phương thức đăng nhập khác (ví dụ Google). Hãy đăng nhập bằng phương thức cũ.',
        showConsoleHint: false,
      };
    case 'auth/network-request-failed':
      return { message: 'Lỗi kết nối mạng. Vui lòng kiểm tra Internet và thử lại.', showConsoleHint: false };
    default:
      if (msg.includes('operation-not-allowed')) {
        return {
          message:
            'Phương thức đăng nhập này chưa được bật trong Firebase Console. Hãy bật trong Authentication → Sign-in method.',
          showConsoleHint: true,
        };
      }
      return { message: `Không thể đăng nhập (${code || 'lỗi hệ thống'}). Vui lòng thử lại.`, showConsoleHint: false };
  }
}

// ==================== GZIP BINARY ENCODER / DECODER ====================
async function encodeSaveState(rawJson: string): Promise<{
  encoding: 'gzip-v1' | 'utf8-v1';
  bytes: Uint8Array;
}> {
  const utf8Bytes = new TextEncoder().encode(rawJson);
  if (typeof CompressionStream !== 'undefined') {
    try {
      const cs = new CompressionStream('gzip');
      const writer = cs.writable.getWriter();
      writer.write(utf8Bytes);
      writer.close();
      const compressedBuf = await new Response(cs.readable).arrayBuffer();
      const compressed = new Uint8Array(compressedBuf);
      if (compressed.byteLength > 0 && compressed.byteLength < utf8Bytes.byteLength) {
        return { encoding: 'gzip-v1', bytes: compressed };
      }
    } catch {
      // Fallback to raw UTF-8 binary chunks
    }
  }
  return { encoding: 'utf8-v1', bytes: utf8Bytes };
}

async function decodeSaveState(
  bytes: Uint8Array,
  encoding: 'gzip-v1' | 'utf8-v1'
): Promise<string> {
  if (encoding === 'gzip-v1') {
    if (typeof DecompressionStream === 'undefined') {
      throw new Error('Trình duyệt hiện tại chưa hỗ trợ giải nén gzip (DecompressionStream).');
    }
    const ds = new DecompressionStream('gzip');
    const writer = ds.writable.getWriter();
    writer.write(bytes);
    writer.close();
    const decompressedBuf = await new Response(ds.readable).arrayBuffer();
    return new TextDecoder().decode(decompressedBuf);
  }
  return new TextDecoder().decode(bytes);
}

function splitBytesIntoChunks(bytes: Uint8Array): Uint8Array[] {
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < bytes.byteLength; offset += MAX_CHUNK_BYTES) {
    chunks.push(bytes.subarray(offset, Math.min(offset + MAX_CHUNK_BYTES, bytes.byteLength)));
  }
  return chunks;
}

function concatUint8Arrays(arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.byteLength, 0);
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    merged.set(arr, offset);
    offset += arr.byteLength;
  }
  return merged;
}

// ==================== FIRESTORE OPERATIONS ====================
function isUserVerifiedForCloud(user: User | null): boolean {
  if (!user) return false;
  if (user.emailVerified) return true;
  return user.providerData.some((p) => p.providerId === 'facebook.com' || p.providerId === 'phone');
}

function isVerifiedSignedIn(): boolean {
  return Boolean(authReady && currentUser && isUserVerifiedForCloud(currentUser));
}

async function ensureUserProfile(user: User): Promise<UserProfileDoc | null> {
  if (!isUserVerifiedForCloud(user)) return null;
  const uid = sanitizeId(user.uid, '', MAX_ID_LEN);
  if (!uid) return null;

  const profilePath = `users/${uid}`;
  const profileRef = doc(db, 'users', uid);

  let snap;
  try {
    snap = await getDoc(profileRef);
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, profilePath);
  }

  const providers = extractProviders(user);
  const preferredName =
    pendingPhoneCoachName ||
    user.displayName ||
    (user.email ? user.email.split('@')[0] : user.phoneNumber ? `HLV ${user.phoneNumber.slice(-4)}` : 'HLV');
  const fallbackName = sanitizeText(preferredName, 'Huấn Luyện Viên', MAX_DISPLAY_NAME_LEN);

  if (!snap.exists()) {
    const newProfile = {
      uid,
      displayName: fallbackName,
      autoCloudSync: true,
      activeSlotId: '',
      providers,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };
    try {
      await setDoc(profileRef, newProfile);
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, profilePath);
    }
    userProfile = {
      uid,
      displayName: fallbackName,
      autoCloudSync: true,
      activeSlotId: '',
      providers,
    };
    return userProfile;
  }

  const data = snap.data() as UserProfileDoc;
  userProfile = {
    uid: data.uid,
    displayName: data.displayName || fallbackName,
    autoCloudSync: typeof data.autoCloudSync === 'boolean' ? data.autoCloudSync : true,
    activeSlotId: typeof data.activeSlotId === 'string' ? data.activeSlotId : '',
    providers: Array.isArray(data.providers) ? data.providers : providers,
    createdAt: data.createdAt,
    updatedAt: data.updatedAt,
  };

  // Keep linked providers fresh if changed
  const prevProvidersKey = [...userProfile.providers].sort().join(',');
  const nextProvidersKey = [...providers].sort().join(',');
  if (prevProvidersKey !== nextProvidersKey) {
    try {
      await updateDoc(profileRef, {
        providers,
        updatedAt: serverTimestamp(),
      });
      userProfile.providers = providers;
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, profilePath);
    }
  }

  return userProfile;
}

async function fetchCloudSaveSlots(showErrors = false): Promise<void> {
  if (!isVerifiedSignedIn() || !currentUser) return;
  const uid = currentUser.uid;
  const savesPath = `users/${uid}/saves`;
  isLoadingSlots = true;
  renderAllUI();

  try {
    const q = query(
      collection(db, 'users', uid, 'saves'),
      where('ownerId', '==', uid),
      limit(10)
    );
    const snap = await getDocs(q);
    const nextMap: Record<string, GameSaveSlotDoc> = {};
    snap.forEach((docSnap) => {
      const data = docSnap.data() as GameSaveSlotDoc;
      if (data && data.slotId) {
        nextMap[data.slotId] = data;
      }
    });
    cloudSlots = nextMap;
  } catch (error) {
    if (showErrors) {
      const qCheck = isQuotaError(error);
      authErrorMsg = qCheck.isQuota
        ? getQuotaMessage(error)
        : 'Không thể tải danh sách bản lưu đám mây. Vui lòng thử lại.';
    }
    try {
      handleFirestoreError(error, OperationType.LIST, savesPath);
    } catch {
      // Logged in structured format by handleFirestoreError
    }
  } finally {
    isLoadingSlots = false;
    renderAllUI();
  }
}

async function saveCurrentGameToSlot(
  slotIdRaw: string,
  opts: { customName?: string; silent?: boolean } = {}
): Promise<boolean> {
  if (!isVerifiedSignedIn() || !currentUser) {
    if (!opts.silent) toast('Vui lòng đăng nhập và xác minh email để lưu lên Đám mây!', '#F59E0B');
    return false;
  }
  const bridge = window.GameBridge;
  if (!bridge || !bridge.hasActiveGame()) {
    if (!opts.silent) toast('Hãy chọn hoặc tạo đội tuyển trước khi lưu lên Đám mây!', '#F59E0B');
    return false;
  }

  const rawJson = bridge.serializeGame();
  const summary = bridge.getGameSummary();
  if (!rawJson || !summary) {
    if (!opts.silent) toast('Không thể đọc dữ liệu game hiện tại.', '#E84057');
    return false;
  }

  const slotId = sanitizeId(slotIdRaw, 'slot_auto', MAX_SLOT_ID_LEN);
  const stateHash = fastHash(rawJson);

  // Skip no-op auto-sync writes when state hasn't changed
  if (opts.silent && slotId === 'slot_auto' && stateHash === lastSyncedHash) {
    return true;
  }

  const uid = currentUser.uid;
  isSyncing = true;
  authErrorMsg = '';
  renderAllUI();

  try {
    if (!userProfile) {
      await ensureUserProfile(currentUser);
    }

    const { encoding, bytes } = await encodeSaveState(rawJson);
    if (bytes.byteLength <= 0 || bytes.byteLength > MAX_TOTAL_BYTES) {
      throw new Error('Dung lượng bản lưu vượt quá giới hạn cho phép.');
    }

    const chunks = splitBytesIntoChunks(bytes);
    if (chunks.length < 1 || chunks.length > MAX_CHUNKS) {
      throw new Error('Bản lưu vượt quá số phân đoạn tối đa cho phép.');
    }

    const slotPath = `users/${uid}/saves/${slotId}`;
    const slotRef = doc(db, 'users', uid, 'saves', slotId);

    // Check latest server state for this slot so create vs update & chunk cleanup are exact
    let prevSnap;
    try {
      prevSnap = await getDoc(slotRef);
    } catch (error) {
      handleFirestoreError(error, OperationType.GET, slotPath);
    }

    const prevData = prevSnap.exists() ? (prevSnap.data() as GameSaveSlotDoc) : null;
    const prevChunkCount = prevData ? clampInt(prevData.chunkCount, 0, MAX_CHUNKS, 0) : 0;

    const defaultSlotLabel =
      slotId === 'slot_auto'
        ? `Auto • ${summary.teamName} (${summary.season})`
        : `${summary.teamName} • Mùa ${summary.season} T${summary.week}`;

    const slotName = sanitizeText(
      opts.customName || prevData?.slotName || defaultSlotLabel,
      defaultSlotLabel,
      MAX_SLOT_NAME_LEN
    );

    const safeTeamId = sanitizeId(summary.teamId, 'club', 64);
    const safeTeamName = sanitizeText(summary.teamName, 'CLB', MAX_TEAM_NAME_LEN);
    const safeTeamRegion = sanitizeText(summary.teamRegion, 'LCK', MAX_TEAM_REGION_LEN);
    const safePhase = sanitizeText(summary.phase, 'SPLIT1', MAX_PHASE_LEN);

    const commonMeta = {
      slotName,
      teamId: safeTeamId,
      teamName: safeTeamName,
      teamRegion: safeTeamRegion,
      season: clampInt(summary.season, 2020, 2999, 2026),
      week: clampInt(summary.week, 1, 60, 1),
      day: clampInt(summary.day, 1, 7, 1),
      phase: safePhase,
      ovr: clampInt(summary.ovr, 0, 120, 75),
      budget: clampNum(summary.budget, -1_000_000_000, 100_000_000_000, 0),
      trophiesCount: clampInt(summary.trophiesCount, 0, 10000, 0),
      encoding,
      chunkCount: chunks.length,
      totalBytes: bytes.byteLength,
      saveVersion: 1,
      updatedAt: serverTimestamp(),
    };

    const batch = writeBatch(db);

    if (prevData) {
      batch.update(slotRef, commonMeta);
    } else {
      batch.set(slotRef, {
        ownerId: uid,
        slotId,
        ...commonMeta,
        createdAt: serverTimestamp(),
      });
    }

    for (let i = 0; i < chunks.length; i++) {
      const chunkId = `chunk_${i}`;
      const chunkRef = doc(db, 'users', uid, 'saves', slotId, 'chunks', chunkId);
      const chunkBytes = Bytes.fromUint8Array(chunks[i]);
      if (prevData && i < prevChunkCount) {
        batch.update(chunkRef, {
          payload: chunkBytes,
          byteLength: chunks[i].byteLength,
          updatedAt: serverTimestamp(),
        });
      } else {
        batch.set(chunkRef, {
          ownerId: uid,
          saveId: slotId,
          chunkIndex: i,
          payload: chunkBytes,
          byteLength: chunks[i].byteLength,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      }
    }

    // Delete any excess stale chunks if the new save compressed into fewer chunks
    for (let i = chunks.length; i < prevChunkCount; i++) {
      const staleRef = doc(db, 'users', uid, 'saves', slotId, 'chunks', `chunk_${i}`);
      batch.delete(staleRef);
    }

    // Also update user's activeSlotId atomically
    if (userProfile && userProfile.activeSlotId !== slotId) {
      batch.update(doc(db, 'users', uid), {
        activeSlotId: slotId,
        updatedAt: serverTimestamp(),
      });
      userProfile.activeSlotId = slotId;
    }

    try {
      await batch.commit();
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, slotPath);
    }

    if (slotId === 'slot_auto') {
      lastSyncedHash = stateHash;
    }
    lastSyncTimeMs = Date.now();

    // Update local cache without an extra read
    cloudSlots[slotId] = {
      ownerId: uid,
      slotId,
      ...commonMeta,
      createdAt: prevData?.createdAt || Timestamp.now(),
      updatedAt: Timestamp.now(),
    };

    if (!opts.silent) {
      const kb = Math.max(1, Math.round(bytes.byteLength / 1024));
      toast(`☁️ Đã lưu "${slotName}" lên Đám mây (${kb} KB)!`, '#22C55E');
    }
    return true;
  } catch (error) {
    const qCheck = isQuotaError(error);
    if (qCheck.isQuota) {
      authErrorMsg = getQuotaMessage(error);
      if (!opts.silent) toast('Đã hết hạn mức Firestore miễn phí trong ngày!', '#E84057');
    } else if (!opts.silent) {
      authErrorMsg = 'Không thể lưu bản lưu lên Đám mây. Vui lòng thử lại.';
      toast('Lỗi lưu Đám mây! Tiến trình vẫn an toàn ở trình duyệt.', '#E84057');
    }
    return false;
  } finally {
    isSyncing = false;
    renderAllUI();
  }
}

async function loadGameFromCloudSlot(slotIdRaw: string): Promise<boolean> {
  if (!isVerifiedSignedIn() || !currentUser) {
    toast('Vui lòng đăng nhập và xác minh email để tải bản lưu Đám mây!', '#F59E0B');
    return false;
  }
  const bridge = window.GameBridge;
  if (!bridge) return false;

  const slotId = sanitizeId(slotIdRaw, 'slot_auto', MAX_SLOT_ID_LEN);
  const uid = currentUser.uid;
  const slotPath = `users/${uid}/saves/${slotId}`;
  const chunksPath = `${slotPath}/chunks`;

  isSyncing = true;
  authErrorMsg = '';
  confirmingLoadSlotId = null;
  renderAllUI();

  try {
    let slotSnap;
    try {
      slotSnap = await getDoc(doc(db, 'users', uid, 'saves', slotId));
    } catch (error) {
      handleFirestoreError(error, OperationType.GET, slotPath);
    }

    if (!slotSnap.exists()) {
      toast('Không tìm thấy ô lưu này trên Đám mây!', '#E84057');
      delete cloudSlots[slotId];
      return false;
    }

    const slotMeta = slotSnap.data() as GameSaveSlotDoc;
    let chunksSnap;
    try {
      const q = query(
        collection(db, 'users', uid, 'saves', slotId, 'chunks'),
        where('ownerId', '==', uid),
        where('saveId', '==', slotId),
        limit(25)
      );
      chunksSnap = await getDocs(q);
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, chunksPath);
    }

    const parts: { index: number; bytes: Uint8Array }[] = [];
    chunksSnap.forEach((docSnap) => {
      const d = docSnap.data();
      const idx = typeof d.chunkIndex === 'number' ? d.chunkIndex : 0;
      const payload = d.payload as Bytes | undefined;
      if (payload && typeof payload.toUint8Array === 'function') {
        parts.push({ index: idx, bytes: payload.toUint8Array() });
      }
    });

    parts.sort((a, b) => a.index - b.index);
    if (parts.length !== slotMeta.chunkCount) {
      throw new Error('Dữ liệu bản lưu đám mây chưa đầy đủ các phân đoạn.');
    }

    const merged = concatUint8Arrays(parts.map((p) => p.bytes));
    const rawJson = await decodeSaveState(merged, slotMeta.encoding);
    const applied = bridge.applyLoadedGame(rawJson);

    if (!applied) {
      throw new Error('Không thể khôi phục dữ liệu trận đấu từ bản lưu.');
    }

    lastSyncedHash = fastHash(rawJson);
    modalOpen = false;
    toast(
      `📥 Đã tải "${slotMeta.slotName}" (${slotMeta.teamName} • Mùa ${slotMeta.season} T${slotMeta.week})!`,
      '#22C55E'
    );
    return true;
  } catch (error) {
    const qCheck = isQuotaError(error);
    authErrorMsg = qCheck.isQuota
      ? getQuotaMessage(error)
      : 'Không thể tải bản lưu Đám mây. Vui lòng thử lại.';
    toast('Lỗi khi tải bản lưu từ Đám mây!', '#E84057');
    return false;
  } finally {
    isSyncing = false;
    renderAllUI();
  }
}

async function renameCloudSlot(slotIdRaw: string, newNameRaw: string): Promise<void> {
  if (!isVerifiedSignedIn() || !currentUser) return;
  const slotId = sanitizeId(slotIdRaw, '', MAX_SLOT_ID_LEN);
  const existingSlot = cloudSlots[slotId];
  if (!slotId || !existingSlot) return;

  const newName = sanitizeText(newNameRaw, existingSlot.slotName, MAX_SLOT_NAME_LEN);
  if (newName === existingSlot.slotName) {
    renamingSlotId = null;
    renderAllUI();
    return;
  }

  const uid = currentUser.uid;
  const slotPath = `users/${uid}/saves/${slotId}`;
  isSyncing = true;
  renderAllUI();

  try {
    await updateDoc(doc(db, 'users', uid, 'saves', slotId), {
      slotName: newName,
      updatedAt: serverTimestamp(),
    });
    cloudSlots[slotId] = { ...existingSlot, slotName: newName, updatedAt: Timestamp.now() };
    renamingSlotId = null;
    toast(`✏️ Đã đổi tên ô lưu thành "${newName}"`, '#0AC8B9');
  } catch (error) {
    try {
      handleFirestoreError(error, OperationType.UPDATE, slotPath);
    } catch {
      // Structured log emitted
    }
    toast('Không thể đổi tên ô lưu!', '#E84057');
  } finally {
    isSyncing = false;
    renderAllUI();
  }
}

async function deleteCloudSlot(slotIdRaw: string): Promise<void> {
  if (!isVerifiedSignedIn() || !currentUser) return;
  const slotId = sanitizeId(slotIdRaw, '', MAX_SLOT_ID_LEN);
  const existingSlot = cloudSlots[slotId];
  if (!slotId || !existingSlot) return;

  const uid = currentUser.uid;
  const slotPath = `users/${uid}/saves/${slotId}`;
  isSyncing = true;
  confirmingDeleteSlotId = null;
  renderAllUI();

  try {
    const batch = writeBatch(db);
    const chunkCount = clampInt(existingSlot.chunkCount, 1, MAX_CHUNKS, 1);
    for (let i = 0; i < chunkCount; i++) {
      batch.delete(doc(db, 'users', uid, 'saves', slotId, 'chunks', `chunk_${i}`));
    }
    batch.delete(doc(db, 'users', uid, 'saves', slotId));
    await batch.commit();

    delete cloudSlots[slotId];
    if (slotId === 'slot_auto') lastSyncedHash = '';
    toast('🗑️ Đã xóa bản lưu trên Đám mây.', '#94A3B8');
  } catch (error) {
    try {
      handleFirestoreError(error, OperationType.DELETE, slotPath);
    } catch {
      // Structured log emitted
    }
    toast('Không thể xóa bản lưu Đám mây!', '#E84057');
  } finally {
    isSyncing = false;
    renderAllUI();
  }
}

async function toggleAutoCloudSync(): Promise<void> {
  if (!isVerifiedSignedIn() || !currentUser || !userProfile) return;
  const uid = currentUser.uid;
  const nextVal = !userProfile.autoCloudSync;
  const profilePath = `users/${uid}`;

  try {
    await updateDoc(doc(db, 'users', uid), {
      autoCloudSync: nextVal,
      updatedAt: serverTimestamp(),
    });
    userProfile.autoCloudSync = nextVal;
    toast(
      nextVal ? '☁️ Đã bật Tự động đồng bộ Đám mây' : 'Đã tắt Tự động đồng bộ Đám mây',
      nextVal ? '#22C55E' : '#94A3B8'
    );
    renderAllUI();
  } catch (error) {
    try {
      handleFirestoreError(error, OperationType.UPDATE, profilePath);
    } catch {
      // Structured log emitted
    }
    toast('Không thể cập nhật cài đặt đồng bộ!', '#E84057');
  }
}

async function saveDisplayName(newNameRaw: string): Promise<void> {
  if (!currentUser) return;
  const newName = sanitizeText(newNameRaw, getDisplayNameForUser(currentUser), MAX_DISPLAY_NAME_LEN);
  isAuthBusy = true;
  renderAllUI();

  try {
    await updateProfile(currentUser, { displayName: newName });
    if (isVerifiedSignedIn() && userProfile) {
      const uid = currentUser.uid;
      const profilePath = `users/${uid}`;
      try {
        await updateDoc(doc(db, 'users', uid), {
          displayName: newName,
          updatedAt: serverTimestamp(),
        });
        userProfile.displayName = newName;
      } catch (error) {
        handleFirestoreError(error, OperationType.UPDATE, profilePath);
      }
    }
    editingDisplayName = false;
    toast(`✅ Đã cập nhật tên HLV: ${newName}`, '#22C55E');
  } catch {
    toast('Không thể cập nhật tên hiển thị!', '#E84057');
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

// ==================== AUTH ACTIONS ====================
async function handleGoogleLogin(): Promise<void> {
  if (isAuthBusy) return;
  isAuthBusy = true;
  authErrorMsg = '';
  authInfoMsg = '';
  showProviderConsoleHint = false;
  renderAllUI();

  try {
    const cred = await signInWithPopup(auth, googleProvider);
    toast(`✅ Đăng nhập Google thành công (${cred.user.displayName || cred.user.email})!`, '#22C55E');
  } catch (error) {
    const mapped = mapAuthError(error);
    authErrorMsg = mapped.message;
    showProviderConsoleHint = mapped.showConsoleHint;
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

async function handleFacebookLogin(): Promise<void> {
  if (isAuthBusy) return;
  isAuthBusy = true;
  authErrorMsg = '';
  authInfoMsg = '';
  showProviderConsoleHint = false;
  renderAllUI();

  try {
    const cred = await signInWithPopup(auth, facebookProvider);
    toast(`✅ Đăng nhập Facebook thành công (${cred.user.displayName || cred.user.email || 'HLV'})!`, '#22C55E');
  } catch (error) {
    const mapped = mapAuthError(error);
    authErrorMsg = mapped.message;
    showProviderConsoleHint = mapped.showConsoleHint;
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

async function handleEmailLogin(email: string, password: string): Promise<void> {
  if (isAuthBusy) return;
  const trimmedEmail = email.trim();
  if (!trimmedEmail || !password) {
    authErrorMsg = 'Vui lòng nhập đầy đủ Email và Mật khẩu.';
    renderAllUI();
    return;
  }

  isAuthBusy = true;
  authErrorMsg = '';
  authInfoMsg = '';
  showProviderConsoleHint = false;
  renderAllUI();

  try {
    const cred = await signInWithEmailAndPassword(auth, trimmedEmail, password);
    if (!cred.user.emailVerified) {
      authInfoMsg =
        'Tài khoản đã đăng nhập nhưng email chưa được xác minh. Hãy kiểm tra hộp thư để bật đồng bộ Đám mây.';
    } else {
      toast('✅ Đăng nhập thành công!', '#22C55E');
    }
  } catch (error) {
    const mapped = mapAuthError(error);
    authErrorMsg = mapped.message;
    showProviderConsoleHint = mapped.showConsoleHint;
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

async function handleEmailRegister(
  coachName: string,
  email: string,
  password: string,
  confirmPass: string
): Promise<void> {
  if (isAuthBusy) return;
  const trimmedName = sanitizeText(coachName, '', MAX_DISPLAY_NAME_LEN);
  const trimmedEmail = email.trim();

  if (!trimmedName) {
    authErrorMsg = 'Vui lòng nhập Tên HLV hiển thị.';
    renderAllUI();
    return;
  }
  if (!trimmedEmail || !trimmedEmail.includes('@')) {
    authErrorMsg = 'Vui lòng nhập địa chỉ Email hợp lệ.';
    renderAllUI();
    return;
  }
  if (password.length < 6) {
    authErrorMsg = 'Mật khẩu cần ít nhất 6 ký tự.';
    renderAllUI();
    return;
  }
  if (password !== confirmPass) {
    authErrorMsg = 'Mật khẩu xác nhận không khớp.';
    renderAllUI();
    return;
  }

  isAuthBusy = true;
  authErrorMsg = '';
  authInfoMsg = '';
  showProviderConsoleHint = false;
  renderAllUI();

  try {
    const cred = await createUserWithEmailAndPassword(auth, trimmedEmail, password);
    await updateProfile(cred.user, { displayName: trimmedName });
    try {
      await sendEmailVerification(cred.user);
      authInfoMsg = `Đã tạo tài khoản và gửi email xác minh tới ${trimmedEmail}. Hãy bấm liên kết trong email rồi nhấn "Tôi đã xác minh" để bật lưu Đám mây!`;
    } catch {
      authInfoMsg =
        'Đã tạo tài khoản thành công! Vui lòng xác minh email để bật tính năng đồng bộ Đám mây.';
    }
    toast('🎉 Tạo tài khoản thành công! Hãy kiểm tra email xác minh.', '#22C55E');
  } catch (error) {
    const mapped = mapAuthError(error);
    authErrorMsg = mapped.message;
    showProviderConsoleHint = mapped.showConsoleHint;
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

async function handlePasswordReset(email: string): Promise<void> {
  if (isAuthBusy) return;
  const trimmedEmail = email.trim();
  if (!trimmedEmail || !trimmedEmail.includes('@')) {
    authErrorMsg = 'Vui lòng nhập Email đã đăng ký để nhận liên kết đặt lại mật khẩu.';
    renderAllUI();
    return;
  }

  isAuthBusy = true;
  authErrorMsg = '';
  authInfoMsg = '';
  showProviderConsoleHint = false;
  renderAllUI();

  try {
    await sendPasswordResetEmail(auth, trimmedEmail);
    authInfoMsg = `Đã gửi email hướng dẫn đặt lại mật khẩu tới ${trimmedEmail}. Vui lòng kiểm tra cả mục Spam.`;
    toast('📧 Đã gửi email đặt lại mật khẩu!', '#0AC8B9');
  } catch (error) {
    const mapped = mapAuthError(error);
    authErrorMsg = mapped.message;
    showProviderConsoleHint = mapped.showConsoleHint;
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

function resetRecaptchaVerifier(): void {
  if (recaptchaVerifier) {
    try {
      recaptchaVerifier.clear();
    } catch {
      // Ignore cleanup errors if widget was already torn down
    }
    recaptchaVerifier = null;
  }
  const existingEl = document.getElementById('firebase-recaptcha-container');
  if (existingEl) {
    existingEl.remove();
  }
}

function ensureRecaptchaVerifier(): RecaptchaVerifier {
  resetRecaptchaVerifier();
  const container = document.createElement('div');
  container.id = 'firebase-recaptcha-container';
  container.style.cssText = 'position:fixed;bottom:0;right:0;z-index:20000;';
  document.body.appendChild(container);

  recaptchaVerifier = new RecaptchaVerifier(auth, container, {
    size: 'invisible',
    'expired-callback': () => {
      resetRecaptchaVerifier();
    },
  });
  return recaptchaVerifier;
}

function clearPhoneFlowState(): void {
  phoneConfirmation = null;
  pendingPhoneE164 = '';
  pendingPhoneCoachName = '';
  resetRecaptchaVerifier();
}

async function handlePhoneSendOtp(
  countryCode: string,
  rawPhone: string,
  coachName: string
): Promise<void> {
  if (isAuthBusy) return;
  pendingPhoneCountryCode = countryCode || '+84';
  pendingPhoneRaw = rawPhone.trim();
  pendingPhoneCoachName = sanitizeText(coachName, '', MAX_DISPLAY_NAME_LEN);

  const normalized = normalizePhoneE164(pendingPhoneCountryCode, pendingPhoneRaw);
  if (!normalized) {
    authErrorMsg =
      'Số điện thoại chưa hợp lệ. Hãy nhập số di động đúng (VD: 0912345678 hoặc kèm mã quốc gia +84912345678).';
    renderAllUI();
    return;
  }

  isAuthBusy = true;
  authErrorMsg = '';
  authInfoMsg = '';
  showProviderConsoleHint = false;
  renderAllUI();

  try {
    const verifier = ensureRecaptchaVerifier();
    const confirmation = await signInWithPhoneNumber(auth, normalized, verifier);
    phoneConfirmation = confirmation;
    pendingPhoneE164 = normalized;
    authInfoMsg = `Đã gửi mã OTP 6 chữ số qua SMS tới ${normalized}. Vui lòng nhập mã bên dưới để hoàn tất!`;
    toast(`📲 Đã gửi mã OTP tới ${normalized}!`, '#0AC8B9');
  } catch (error) {
    resetRecaptchaVerifier();
    const mapped = mapAuthError(error);
    authErrorMsg = mapped.message;
    showProviderConsoleHint = mapped.showConsoleHint;
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

async function handlePhoneVerifyOtp(rawOtp: string): Promise<void> {
  if (isAuthBusy || !phoneConfirmation) return;
  const otp = String(rawOtp || '').replace(/\D/g, '');
  if (otp.length < 6) {
    authErrorMsg = 'Vui lòng nhập đủ 6 chữ số mã OTP trong tin nhắn SMS.';
    renderAllUI();
    return;
  }

  isAuthBusy = true;
  authErrorMsg = '';
  authInfoMsg = '';
  showProviderConsoleHint = false;
  renderAllUI();

  const desiredName = pendingPhoneCoachName;
  try {
    const cred = await phoneConfirmation.confirm(otp);
    if (desiredName && (!cred.user.displayName || cred.user.displayName !== desiredName)) {
      await updateProfile(cred.user, { displayName: desiredName });
      const uid = sanitizeId(cred.user.uid, '', MAX_ID_LEN);
      if (uid && userProfile && userProfile.displayName !== desiredName) {
        try {
          await updateDoc(doc(db, 'users', uid), {
            displayName: desiredName,
            updatedAt: serverTimestamp(),
          });
          userProfile.displayName = desiredName;
        } catch {
          // Profile may still be initializing via onAuthStateChanged
        }
      }
    }
    clearPhoneFlowState();
    toast(
      `✅ Xác thực SĐT thành công! Chào mừng ${desiredName || cred.user.displayName || cred.user.phoneNumber || 'HLV'}!`,
      '#22C55E'
    );
  } catch (error) {
    const mapped = mapAuthError(error);
    authErrorMsg = mapped.message;
    showProviderConsoleHint = mapped.showConsoleHint;
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

async function handleResendVerification(): Promise<void> {
  if (!currentUser || isAuthBusy) return;
  isAuthBusy = true;
  authErrorMsg = '';
  renderAllUI();

  try {
    await sendEmailVerification(currentUser);
    authInfoMsg = `Đã gửi lại email xác minh tới ${currentUser.email || 'hộp thư của bạn'}.`;
    toast('📧 Đã gửi lại email xác minh!', '#0AC8B9');
  } catch (error) {
    const mapped = mapAuthError(error);
    authErrorMsg = mapped.message;
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

async function handleRecheckVerification(): Promise<void> {
  if (!currentUser || isAuthBusy) return;
  isAuthBusy = true;
  authErrorMsg = '';
  authInfoMsg = '';
  renderAllUI();

  try {
    await currentUser.reload();
    await currentUser.getIdToken(true);
    currentUser = auth.currentUser;
    if (isUserVerifiedForCloud(currentUser) && currentUser) {
      authInfoMsg = 'Email đã được xác minh thành công! Đã mở khóa Lưu Đám Mây.';
      toast('✅ Tài khoản đã được xác minh! Đã mở khóa Lưu Đám Mây.', '#22C55E');
      await ensureUserProfile(currentUser);
      await fetchCloudSaveSlots(true);
    } else {
      authErrorMsg =
        'Email vẫn chưa được xác minh. Hãy mở email từ Firebase, nhấn liên kết xác nhận rồi thử lại.';
    }
  } catch {
    authErrorMsg = 'Không thể kiểm tra trạng thái xác minh lúc này.';
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

async function handleLogout(): Promise<void> {
  if (isAuthBusy) return;
  isAuthBusy = true;
  renderAllUI();

  try {
    if (autoSyncTimer) {
      clearTimeout(autoSyncTimer);
      autoSyncTimer = null;
    }
    await signOut(auth);
    userProfile = null;
    cloudSlots = {};
    lastSyncedHash = '';
    authErrorMsg = '';
    authInfoMsg = '';
    confirmingDeleteSlotId = null;
    confirmingLoadSlotId = null;
    renamingSlotId = null;
    editingDisplayName = false;
    toast('Đã đăng xuất tài khoản. Dữ liệu cục bộ trên trình duyệt vẫn được giữ nguyên.', '#94A3B8');
  } catch {
    toast('Lỗi khi đăng xuất!', '#E84057');
  } finally {
    isAuthBusy = false;
    renderAllUI();
  }
}

// ==================== AUTO-SYNC DEBOUNCE ====================
function scheduleAutoCloudSync(explicitNotify = false): void {
  if (!isVerifiedSignedIn() || !currentUser) return;
  if (explicitNotify) {
    // Explicit user click on 💾 save button -> save immediately to auto cloud slot
    if (autoSyncTimer) {
      clearTimeout(autoSyncTimer);
      autoSyncTimer = null;
    }
    void saveCurrentGameToSlot('slot_auto', { silent: false });
    return;
  }

  if (userProfile && !userProfile.autoCloudSync) return;

  if (autoSyncTimer) clearTimeout(autoSyncTimer);
  // Debounce >= 3.5s so rapid multi-step updates only produce 1 compact Firestore write
  autoSyncTimer = setTimeout(() => {
    autoSyncTimer = null;
    if (isVerifiedSignedIn() && (!userProfile || userProfile.autoCloudSync)) {
      void saveCurrentGameToSlot('slot_auto', { silent: true });
    }
  }, 3500);
}

function getMostRecentCloudSlot(): GameSaveSlotDoc | null {
  const list = Object.values(cloudSlots);
  if (!list.length) return null;
  list.sort((a, b) => {
    const ta = a.updatedAt ? a.updatedAt.toMillis() : 0;
    const tb = b.updatedAt ? b.updatedAt.toMillis() : 0;
    return tb - ta;
  });
  return list[0];
}

// ==================== UI RENDERING ====================
function ensureCloudModalHost(): HTMLElement {
  let overlay = document.getElementById('cloudAuthOverlay');
  if (!overlay) {
    overlay = document.createElement('div');
    overlay.id = 'cloudAuthOverlay';
    overlay.className = 'overlay hidden';
    overlay.style.zIndex = '1100';
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay && !isSyncing && !isAuthBusy) {
        modalOpen = false;
        renderModal();
      }
    });
    document.body.appendChild(overlay);
  }
  return overlay;
}

function renderAvatarHtml(user: User | null, size = 34): string {
  if (!user) {
    return `<div style="width:${size}px;height:${size}px;border-radius:50%;background:rgba(200,170,110,0.16);border:1px solid var(--gold-dim);display:inline-flex;align-items:center;justify-content:center;font-size:${Math.round(size * 0.45)}px;color:var(--gold-bright);flex-shrink:0;">👤</div>`;
  }
  const name = getDisplayNameForUser(user);
  if (user.photoURL) {
    return `<img src="${esc(user.photoURL)}" alt="${esc(name)}" referrerpolicy="no-referrer" style="width:${size}px;height:${size}px;border-radius:50%;object-fit:cover;border:1.5px solid var(--gold);flex-shrink:0;" />`;
  }
  return `<div style="width:${size}px;height:${size}px;border-radius:50%;background:linear-gradient(135deg,#1d4ed8,#0ac8b9);border:1.5px solid var(--gold);display:inline-flex;align-items:center;justify-content:center;font-weight:700;font-size:${Math.round(size * 0.38)}px;color:#fff;flex-shrink:0;">${esc(getInitials(name))}</div>`;
}

function renderGoogleSvg(): string {
  return `<svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true" style="flex-shrink:0;"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>`;
}

function renderFacebookSvg(): string {
  return `<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" style="flex-shrink:0;"><path d="M24 12.073c0-6.627-5.373-12-12-12s-12 5.373-12 12c0 5.99 4.388 10.954 10.125 11.854v-8.385H7.078v-3.47h3.047V9.43c0-3.007 1.792-4.669 4.533-4.669 1.312 0 2.686.235 2.686.235v2.953H15.83c-1.491 0-1.956.925-1.956 1.874v2.25h3.328l-.532 3.47h-2.796v8.385C19.612 23.027 24 18.062 24 12.073z"/></svg>`;
}

function renderStartAuthBar(): void {
  const host = document.getElementById('startAuthBar');
  if (!host) return;

  if (!authReady) {
    host.innerHTML = `
      <div class="panel mb-3 flex items-center justify-between gap-2" style="padding:10px 14px;border-color:rgba(10,200,185,0.28);">
        <span class="text-muted" style="font-size:12.5px;">☁️ Đang kết nối hệ thống tài khoản & Lưu Đám Mây...</span>
      </div>`;
    return;
  }

  if (!currentUser) {
    host.innerHTML = `
      <div class="panel mb-3 flex flex-wrap items-center justify-between gap-3" style="padding:12px 16px;border-color:rgba(200,170,110,0.42);background:linear-gradient(135deg, rgba(16,32,56,0.92), rgba(10,20,38,0.96));">
        <div class="flex items-center gap-3">
          ${renderAvatarHtml(null, 38)}
          <div>
            <div class="font-title text-gold-bright" style="font-size:14px;">☁️ Tài Khoản & Lưu Game Đám Mây</div>
            <div class="text-muted" style="font-size:12px;">Đăng nhập bằng Google, Facebook, SĐT hoặc Email để đồng bộ đội tuyển trên mọi thiết bị</div>
          </div>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button class="btn btn-sm btn-gold" onclick="window.CloudAuth.openModal('login')">🔐 Đăng Nhập</button>
          <button class="btn btn-sm btn-cyan" onclick="window.CloudAuth.openModal('register')">✨ Tạo Tài Khoản</button>
        </div>
      </div>`;
    return;
  }

  const name = getDisplayNameForUser(currentUser);
  const latest = getMostRecentCloudSlot();
  const count = Object.keys(cloudSlots).length;
  const isVerified = isUserVerifiedForCloud(currentUser);
  const verifiedBadge = isVerified
    ? `<span class="badge tier-A" style="font-size:10px;">☁️ Đã bật Đám mây (${count}/5 ô)</span>`
    : `<span class="badge tier-C" style="font-size:10px;">⚠️ Chưa xác minh email</span>`;

  host.innerHTML = `
    <div class="panel mb-3 flex flex-wrap items-center justify-between gap-3" style="padding:12px 16px;border-color:rgba(10,200,185,0.48);background:linear-gradient(135deg, rgba(10,40,60,0.75), rgba(9,20,40,0.95));">
      <div class="flex items-center gap-3">
        ${renderAvatarHtml(currentUser, 40)}
        <div>
          <div class="flex flex-wrap items-center gap-2">
            <strong class="text-gold-bright" style="font-size:14px;">${esc(name)}</strong>
            ${verifiedBadge}
          </div>
          <div class="text-muted" style="font-size:12px;">
            ${
              latest
                ? `Bản lưu mới nhất: <b class="text-cyan">${esc(latest.teamName)}</b> (${esc(latest.teamRegion)} • Mùa ${latest.season} T${latest.week} • OVR ${latest.ovr})`
                : isLoadingSlots
                  ? 'Đang kiểm tra các bản lưu trên Đám mây...'
                  : isVerified
                    ? 'Chưa có bản lưu nào trên Đám mây — chọn đội bên dưới để bắt đầu!'
                    : 'Xác minh email để tải & đồng bộ bản lưu Đám mây'
            }
          </div>
        </div>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        ${
          latest && isVerified
            ? `<button class="btn btn-sm btn-green" onclick="window.CloudAuth.loadLatestCloudSave()" ${isSyncing ? 'disabled' : ''}>📥 Tiếp Tục Bản Lưu Cloud</button>`
            : ''
        }
        <button class="btn btn-sm btn-cyan" onclick="window.CloudAuth.openModal('login')">☁️ Quản Lý Tài Khoản & Lưu</button>
      </div>
    </div>`;
}

function renderTopAuthButton(): void {
  const btn = document.getElementById('topAuthBtn');
  if (!btn) return;

  if (!authReady) {
    btn.innerHTML = `☁️ ...`;
    btn.title = 'Đang kết nối Đám mây';
    return;
  }

  if (!currentUser) {
    btn.innerHTML = `👤 Đăng Nhập`;
    btn.title = 'Đăng nhập hoặc Tạo tài khoản để lưu game lên Đám mây';
    btn.style.borderColor = 'rgba(200,170,110,0.6)';
    return;
  }

  const shortName = getDisplayNameForUser(currentUser).slice(0, 12);
  const isVerified = isUserVerifiedForCloud(currentUser);
  const icon = isSyncing ? '⏳' : isVerified ? '☁️' : '⚠️';
  btn.innerHTML = `${icon} ${esc(shortName)}`;
  btn.title = isVerified
    ? `Tài khoản: ${getDisplayNameForUser(currentUser)} — Nhấn để mở Lưu Đám Mây`
    : 'Email chưa xác minh — Nhấn để xem hướng dẫn xác minh';
  btn.style.borderColor = isVerified ? 'rgba(10,200,185,0.65)' : 'rgba(245,158,11,0.75)';
}

function renderSignedOutModalContent(): string {
  const consoleProvidersUrl = `https://console.firebase.google.com/project/${FIREBASE_PROJECT_ID}/authentication/providers`;

  const socialSection = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:14px;">
      <button type="button" id="btnAuthGoogle" class="btn" ${isAuthBusy ? 'disabled' : ''} style="background:#ffffff;color:#111827;border-color:#d1d5db;display:flex;align-items:center;justify-content:center;gap:8px;padding:10px 12px;font-weight:700;">
        ${renderGoogleSvg()}
        <span>Google</span>
      </button>
      <button type="button" id="btnAuthFacebook" class="btn" ${isAuthBusy ? 'disabled' : ''} style="background:#1877F2;color:#ffffff;border-color:#166FE5;display:flex;align-items:center;justify-content:center;gap:8px;padding:10px 12px;font-weight:700;">
        ${renderFacebookSvg()}
        <span>Facebook</span>
      </button>
    </div>
    <div style="display:flex;align-items:center;gap:10px;margin:12px 0 14px;color:var(--text-muted);font-size:11.5px;">
      <div style="flex:1;height:1px;background:rgba(200,170,110,0.22);"></div>
      <span>HOẶC DÙNG EMAIL & MẬT KHẨU</span>
      <div style="flex:1;height:1px;background:rgba(200,170,110,0.22);"></div>
    </div>`;

  const tabsHtml = `
    <div class="flex gap-2 mb-3">
      <button type="button" class="btn btn-sm ${activeAuthTab === 'login' ? 'btn-gold' : 'btn-ghost'}" style="flex:1;" data-auth-tab="login">Đăng Nhập</button>
      <button type="button" class="btn btn-sm ${activeAuthTab === 'register' ? 'btn-cyan' : 'btn-ghost'}" style="flex:1;" data-auth-tab="register">Tạo Tài Khoản</button>
      <button type="button" class="btn btn-sm ${activeAuthTab === 'phone' ? 'btn-green' : 'btn-ghost'}" style="flex:1;" data-auth-tab="phone">📱 SĐT (OTP)</button>
    </div>`;

  let formHtml = '';
  if (activeAuthTab === 'login') {
    if (showForgotPassword) {
      formHtml = `
        <form id="cloudResetForm" class="flex flex-col gap-2">
          <div class="flex items-center justify-between gap-2 mb-1">
            <strong class="text-gold-bright" style="font-size:13.5px;">🔑 Đặt Lại Mật Khẩu</strong>
            <button type="button" id="btnBackToLogin" class="btn btn-sm btn-ghost" style="padding:3px 8px;font-size:11.5px;" ${isAuthBusy ? 'disabled' : ''}>← Quay lại Đăng Nhập</button>
          </div>
          <p class="text-muted" style="font-size:12.5px;">Nhập email đã đăng ký tài khoản mật khẩu. Hệ thống sẽ gửi đường dẫn đặt lại mật khẩu vào hộp thư của bạn.</p>
          <div>
            <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Email tài khoản</label>
            <input id="authResetEmail" type="email" autocomplete="email" value="${esc(pendingResetEmail)}" placeholder="hlv@example.com" required style="width:100%;" />
          </div>
          <button type="submit" class="btn btn-gold mt-2" style="width:100%;padding:10px;" ${isAuthBusy ? 'disabled' : ''}>
            ${isAuthBusy ? '⏳ Đang gửi...' : '📧 Gửi Email Đặt Lại Mật Khẩu'}
          </button>
        </form>`;
    } else {
      formHtml = `
        ${socialSection}
        <form id="cloudLoginForm" class="flex flex-col gap-2">
          <div>
            <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Email</label>
            <input id="authLoginEmail" type="email" autocomplete="email" value="${esc(pendingResetEmail)}" placeholder="hlv@example.com" required style="width:100%;" />
          </div>
          <div>
            <div class="flex items-center justify-between" style="margin-bottom:4px;">
              <label class="text-muted" style="font-size:11.5px;">Mật khẩu</label>
              <button type="button" id="btnOpenForgotPass" style="background:none;border:none;padding:0;color:var(--cyan);font-size:11.5px;cursor:pointer;text-decoration:underline;" ${isAuthBusy ? 'disabled' : ''}>Quên mật khẩu?</button>
            </div>
            <input id="authLoginPass" type="password" autocomplete="current-password" placeholder="Nhập mật khẩu" required style="width:100%;" />
          </div>
          <button type="submit" class="btn btn-gold mt-2" style="width:100%;padding:10px;" ${isAuthBusy ? 'disabled' : ''}>
            ${isAuthBusy ? '⏳ Đang đăng nhập...' : '🔐 Đăng Nhập Vào Tài Khoản'}
          </button>
        </form>`;
    }
  } else if (activeAuthTab === 'register') {
    formHtml = `
      ${socialSection}
      <form id="cloudRegisterForm" class="flex flex-col gap-2">
        <div>
          <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Tên HLV hiển thị</label>
          <input id="authRegName" type="text" maxlength="${MAX_DISPLAY_NAME_LEN}" placeholder="VD: HLV kkOma, HLV Khôi..." required style="width:100%;" />
        </div>
        <div>
          <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Email</label>
          <input id="authRegEmail" type="email" autocomplete="email" placeholder="hlv@example.com" required style="width:100%;" />
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
          <div>
            <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Mật khẩu (≥ 6 ký tự)</label>
            <input id="authRegPass" type="password" autocomplete="new-password" minlength="6" placeholder="••••••" required style="width:100%;" />
          </div>
          <div>
            <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Xác nhận mật khẩu</label>
            <input id="authRegPass2" type="password" autocomplete="new-password" minlength="6" placeholder="••••••" required style="width:100%;" />
          </div>
        </div>
        <button type="submit" class="btn btn-cyan mt-2" style="width:100%;padding:10px;" ${isAuthBusy ? 'disabled' : ''}>
          ${isAuthBusy ? '⏳ Đang tạo tài khoản...' : '✨ Tạo Tài Khoản Mới'}
        </button>
      </form>`;
  } else if (activeAuthTab === 'phone') {
    const countryOptions = [
      { code: '+84', label: '🇻🇳 +84 (VN)' },
      { code: '+1', label: '🇺🇸 +1 (US/CA)' },
      { code: '+82', label: '🇰🇷 +82 (KR)' },
      { code: '+81', label: '🇯🇵 +81 (JP)' },
      { code: '+65', label: '🇸🇬 +65 (SG)' },
      { code: '+61', label: '🇦🇺 +61 (AU)' },
      { code: '+44', label: '🇬🇧 +44 (UK)' },
    ];
    if (!phoneConfirmation) {
      formHtml = `
        <form id="cloudPhoneSendForm" class="flex flex-col gap-2">
          <p class="text-muted" style="font-size:12px;">
            Tạo tài khoản mới hoặc đăng nhập nhanh bằng <b>Số Điện Thoại (SMS OTP)</b>. Nếu SĐT chưa có tài khoản, hệ thống sẽ tự động tạo mới cho bạn.
          </p>
          <div>
            <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Tên HLV hiển thị (tùy chọn khi tạo mới)</label>
            <input id="authPhoneName" type="text" maxlength="${MAX_DISPLAY_NAME_LEN}" value="${esc(pendingPhoneCoachName)}" placeholder="VD: HLV kkOma, HLV Khôi..." style="width:100%;" />
          </div>
          <div>
            <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Số điện thoại</label>
            <div style="display:grid;grid-template-columns:126px 1fr;gap:8px;">
              <select id="authPhoneCode" style="width:100%;">
                ${countryOptions
                  .map(
                    (opt) =>
                      `<option value="${opt.code}" ${pendingPhoneCountryCode === opt.code ? 'selected' : ''}>${opt.label}</option>`
                  )
                  .join('')}
              </select>
              <input id="authPhoneNumber" type="tel" autocomplete="tel" value="${esc(pendingPhoneRaw)}" placeholder="0912 345 678" required style="width:100%;" />
            </div>
          </div>
          <button type="submit" class="btn btn-green mt-2" style="width:100%;padding:10px;" ${isAuthBusy ? 'disabled' : ''}>
            ${isAuthBusy ? '⏳ Đang gửi mã OTP...' : '📲 Gửi Mã Xác Thực OTP (SMS)'}
          </button>
        </form>`;
    } else {
      formHtml = `
        <form id="cloudPhoneVerifyForm" class="flex flex-col gap-2">
          <div class="card" style="padding:10px 12px;border-color:rgba(10,200,185,0.45);background:rgba(10,40,60,0.45);font-size:12.5px;">
            <div class="flex items-center justify-between gap-2">
              <span>Mã OTP đã gửi tới <b class="text-cyan">${esc(pendingPhoneE164)}</b></span>
              <button type="button" id="btnPhoneChangeNumber" class="btn btn-sm btn-ghost" style="padding:2px 8px;font-size:11px;" ${isAuthBusy ? 'disabled' : ''}>Đổi SĐT</button>
            </div>
          </div>
          <div>
            <label class="text-muted" style="font-size:11.5px;display:block;margin-bottom:4px;">Nhập mã OTP (6 chữ số)</label>
            <input id="authPhoneOtp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456" required style="width:100%;text-align:center;font-size:18px;letter-spacing:6px;font-weight:700;" />
          </div>
          <button type="submit" class="btn btn-green mt-2" style="width:100%;padding:10px;" ${isAuthBusy ? 'disabled' : ''}>
            ${isAuthBusy ? '⏳ Đang xác thực...' : '✅ Xác Nhận OTP & Tạo / Đăng Nhập'}
          </button>
          <button type="button" id="btnPhoneResendOtp" class="btn btn-sm btn-ghost" style="width:100%;" ${isAuthBusy ? 'disabled' : ''}>
            🔄 Gửi lại mã OTP mới
          </button>
        </form>`;
    }
  }

  const alertHtml = `
    ${
      authErrorMsg
        ? `<div class="card mb-3" style="padding:10px 12px;border-color:rgba(232,64,87,0.7);background:rgba(232,64,87,0.12);color:#FCA5A5;font-size:12.5px;">
            <div>⚠️ ${esc(authErrorMsg)}</div>
            ${
              showProviderConsoleHint
                ? `<div class="mt-2" style="font-size:11.5px;color:#FDE68A;">
                    👉 Hướng dẫn nhanh: Mở <b>Firebase Console → Authentication → Sign-in method</b> tại:<br/>
                    <span style="word-break:break-all;color:#67E8F9;user-select:all;">${esc(consoleProvidersUrl)}</span><br/>
                    sau đó bật <b>Phone (SĐT)</b>, <b>Email/Password</b> và/hoặc <b>Facebook</b>. (Đăng nhập <b>Google</b> đã hoạt động ngay!)
                  </div>`
                : ''
            }
          </div>`
        : ''
    }
    ${
      authInfoMsg
        ? `<div class="card mb-3" style="padding:10px 12px;border-color:rgba(34,197,94,0.65);background:rgba(34,197,94,0.12);color:#86EFAC;font-size:12.5px;">
            ✅ ${esc(authInfoMsg)}
          </div>`
        : ''
    }`;

  return `
    <div class="flex items-center justify-between gap-2 mb-3">
      <div>
        <h3 class="font-title text-gold-bright" style="font-size:18px;">☁️ Tài Khoản & Lưu Game Đám Mây</h3>
        <div class="text-muted" style="font-size:12px;">Lưu tối đa 5 ô dữ liệu và tiếp tục sự nghiệp HLV trên mọi thiết bị</div>
      </div>
      <button type="button" id="btnCloseCloudModal" class="btn btn-sm btn-ghost">✕</button>
    </div>
    ${alertHtml}
    ${tabsHtml}
    ${formHtml}
  `;
}

function renderSignedInModalContent(user: User): string {
  const name = getDisplayNameForUser(user);
  const providers = extractProviders(user);
  const hasGame = Boolean(window.GameBridge?.hasActiveGame());
  const summary = hasGame ? window.GameBridge?.getGameSummary() : null;
  const autoSyncOn = userProfile ? userProfile.autoCloudSync : true;
  const isVerified = isUserVerifiedForCloud(user);

  const verifyBanner = !isVerified
    ? `
      <div class="card mb-3" style="padding:12px;border-color:rgba(245,158,11,0.75);background:rgba(245,158,11,0.12);">
        <div style="font-weight:700;color:#FDE68A;font-size:13px;">⚠️ Tài khoản chưa xác minh Email</div>
        <p class="text-muted mt-1 mb-2" style="font-size:12px;">
          Để bảo vệ dữ liệu Đám mây của bạn, hãy mở hộp thư <b>${esc(user.email || '')}</b> và bấm liên kết xác minh tài khoản.
        </p>
        <div class="flex flex-wrap gap-2">
          <button type="button" id="btnRecheckVerify" class="btn btn-sm btn-green" ${isAuthBusy ? 'disabled' : ''}>✅ Tôi đã xác minh (Kiểm tra lại)</button>
          <button type="button" id="btnResendVerify" class="btn btn-sm btn-ghost" ${isAuthBusy ? 'disabled' : ''}>📧 Gửi lại Email xác minh</button>
        </div>
      </div>`
    : '';

  const alertHtml = `
    ${
      authErrorMsg
        ? `<div class="card mb-3" style="padding:10px 12px;border-color:rgba(232,64,87,0.7);background:rgba(232,64,87,0.12);color:#FCA5A5;font-size:12px;">⚠️ ${esc(authErrorMsg)}</div>`
        : ''
    }
    ${
      authInfoMsg
        ? `<div class="card mb-3" style="padding:10px 12px;border-color:rgba(34,197,94,0.65);background:rgba(34,197,94,0.12);color:#86EFAC;font-size:12px;">✅ ${esc(authInfoMsg)}</div>`
        : ''
    }`;

  const profileHeader = `
    <div class="card mb-3" style="padding:12px 14px;border-color:rgba(200,170,110,0.4);">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-3">
          ${renderAvatarHtml(user, 44)}
          <div>
            ${
              editingDisplayName
                ? `<form id="cloudEditNameForm" class="flex items-center gap-2">
                    <input id="authEditNameInput" type="text" maxlength="${MAX_DISPLAY_NAME_LEN}" value="${esc(name)}" style="padding:4px 8px;font-size:13px;max-width:180px;" required />
                    <button type="submit" class="btn btn-sm btn-green" ${isAuthBusy ? 'disabled' : ''}>Lưu</button>
                    <button type="button" id="btnCancelEditName" class="btn btn-sm btn-ghost">Hủy</button>
                  </form>`
                : `<div class="flex flex-wrap items-center gap-2">
                    <strong class="text-gold-bright" style="font-size:15px;">${esc(name)}</strong>
                    <button type="button" id="btnStartEditName" class="btn btn-sm btn-ghost" style="padding:2px 6px;font-size:11px;" title="Đổi tên hiển thị">✏️</button>
                  </div>`
            }
            <div class="text-muted" style="font-size:12px;">${esc(user.email || user.phoneNumber || 'Tài khoản liên kết')}</div>
            <div class="flex flex-wrap items-center gap-1 mt-1">
              ${providers
                .map((p) => `<span class="badge tier-A" style="font-size:10px;">${esc(getProviderLabel(p))}</span>`)
                .join('')}
              ${
                isVerified
                  ? `<span class="badge tier-S" style="font-size:10px;">Đã xác minh</span>`
                  : `<span class="badge tier-C" style="font-size:10px;">Chờ xác minh</span>`
              }
            </div>
          </div>
        </div>
        <button type="button" id="btnAuthLogout" class="btn btn-sm btn-red" ${isAuthBusy || isSyncing ? 'disabled' : ''}>🚪 Đăng Xuất</button>
      </div>
    </div>`;

  const currentLocalBox =
    hasGame && summary
      ? `
      <div class="card mb-3" style="padding:10px 14px;border-color:rgba(10,200,185,0.45);background:rgba(10,40,60,0.45);">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div style="font-size:11.5px;color:var(--cyan);font-weight:700;">🎮 ĐANG CHƠI HIỆN TẠI (TRÌNH DUYỆT)</div>
            <div style="font-size:13px;margin-top:2px;">
              <b>${esc(summary.teamName)}</b> <span class="badge tier-A" style="font-size:10px;">${esc(summary.teamRegion)}</span>
              • Mùa ${summary.season} • Tuần ${summary.week} (${esc(PHASE_LABELS[summary.phase] || summary.phase)}) • OVR <b class="text-gold-bright">${summary.ovr}</b>
            </div>
          </div>
          ${
            isVerified
              ? `<button type="button" id="btnQuickCloudSave" class="btn btn-sm btn-gold" ${isSyncing ? 'disabled' : ''}>${isSyncing ? '⏳ Đang lưu...' : '☁️ Lưu Ngay (Auto)'}</button>`
              : ''
          }
        </div>
      </div>`
      : '';

  const controlsBar = isVerified
    ? `
      <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div class="flex items-center gap-2">
          <button type="button" id="btnToggleAutoSync" class="btn btn-sm ${autoSyncOn ? 'btn-cyan' : 'btn-ghost'}" ${isSyncing ? 'disabled' : ''}>
            ${autoSyncOn ? '✅ Tự động đồng bộ: BẬT' : '⏸️ Tự động đồng bộ: TẮT'}
          </button>
          ${lastSyncTimeMs ? `<span class="text-muted" style="font-size:11px;">Đồng bộ gần nhất: ${new Date(lastSyncTimeMs).toLocaleTimeString('vi-VN')}</span>` : ''}
        </div>
        <button type="button" id="btnRefreshCloudSlots" class="btn btn-sm btn-ghost" ${isLoadingSlots || isSyncing ? 'disabled' : ''}>
          ${isLoadingSlots ? '⏳ Đang tải...' : '🔄 Làm mới danh sách'}
        </button>
      </div>`
    : '';

  const slotsHtml = isVerified
    ? `<div class="flex flex-col gap-2">
        ${SLOT_DEFS.map((def) => {
          const slot = cloudSlots[def.id];
          const isRenaming = renamingSlotId === def.id;
          const isConfirmDel = confirmingDeleteSlotId === def.id;
          const isConfirmLoad = confirmingLoadSlotId === def.id;

          if (!slot) {
            return `
              <div class="card flex flex-wrap items-center justify-between gap-2" style="padding:11px 13px;border-style:dashed;border-color:rgba(148,163,184,0.35);">
                <div>
                  <div style="font-size:13px;font-weight:700;color:var(--text-muted);">${esc(def.label)}</div>
                  <div class="text-muted" style="font-size:11.5px;">Ô trống — Chưa có bản lưu</div>
                </div>
                ${
                  hasGame
                    ? `<button type="button" class="btn btn-sm btn-cyan" data-save-slot="${def.id}" ${isSyncing ? 'disabled' : ''}>☁️ Lưu vào ô này</button>`
                    : `<span class="text-muted" style="font-size:11px;">Vào game để lưu</span>`
                }
              </div>`;
          }

          const kb = Math.max(1, Math.round((slot.totalBytes || 0) / 1024));
          return `
            <div class="card" style="padding:11px 13px;border-color:${def.isAuto ? 'rgba(10,200,185,0.5)' : 'rgba(200,170,110,0.42)'};">
              <div class="flex flex-wrap items-start justify-between gap-2">
                <div style="min-width:200px;flex:1;">
                  ${
                    isRenaming
                      ? `<form class="flex items-center gap-2 mb-1" data-rename-form="${def.id}">
                          <input type="text" maxlength="${MAX_SLOT_NAME_LEN}" value="${esc(slot.slotName)}" style="padding:4px 8px;font-size:12.5px;flex:1;min-width:140px;" required />
                          <button type="submit" class="btn btn-sm btn-green" ${isSyncing ? 'disabled' : ''}>Lưu</button>
                          <button type="button" class="btn btn-sm btn-ghost" data-cancel-rename="1">Hủy</button>
                        </form>`
                      : `<div class="flex flex-wrap items-center gap-2">
                          <strong class="text-gold-bright" style="font-size:13.5px;">${esc(slot.slotName)}</strong>
                          ${def.isAuto ? `<span class="badge tier-A" style="font-size:9.5px;">AUTO</span>` : ''}
                          <button type="button" class="btn btn-sm btn-ghost" style="padding:1px 6px;font-size:10.5px;" data-start-rename="${def.id}" title="Đổi tên ô lưu">✏️</button>
                        </div>`
                  }
                  <div style="font-size:12px;margin-top:3px;">
                    <b>${esc(slot.teamName)}</b> <span class="badge tier-B" style="font-size:10px;">${esc(slot.teamRegion)}</span>
                    • Mùa ${slot.season} • T${slot.week} (${esc(PHASE_LABELS[slot.phase] || slot.phase)})
                    • OVR <b class="text-gold-bright">${slot.ovr}</b>
                    • ${esc(formatMoney(slot.budget))}
                    ${slot.trophiesCount > 0 ? `• 🏆 ${slot.trophiesCount}` : ''}
                  </div>
                  <div class="text-muted" style="font-size:11px;margin-top:2px;">
                    Lưu lúc: ${esc(formatTimestamp(slot.updatedAt))} • ${kb} KB (${slot.encoding === 'gzip-v1' ? 'nén Gzip' : 'UTF-8'})
                  </div>
                </div>

                <div class="flex flex-wrap items-center gap-1">
                  ${
                    isConfirmLoad
                      ? `<button type="button" class="btn btn-sm btn-green" data-confirm-load="${def.id}" ${isSyncing ? 'disabled' : ''}>✓ Xác nhận tải</button>
                         <button type="button" class="btn btn-sm btn-ghost" data-cancel-confirm="1">Hủy</button>`
                      : isConfirmDel
                        ? `<button type="button" class="btn btn-sm btn-red" data-confirm-del="${def.id}" ${isSyncing ? 'disabled' : ''}>✓ Xác nhận xóa</button>
                           <button type="button" class="btn btn-sm btn-ghost" data-cancel-confirm="1">Hủy</button>`
                        : `${
                            hasGame
                              ? `<button type="button" class="btn btn-sm btn-gold" data-save-slot="${def.id}" ${isSyncing ? 'disabled' : ''} title="Ghi đè bản lưu hiện tại vào ô này">☁️ Ghi đè</button>`
                              : ''
                          }
                           <button type="button" class="btn btn-sm btn-green" data-ask-load="${def.id}" ${isSyncing ? 'disabled' : ''}>📥 Tải về</button>
                           <button type="button" class="btn btn-sm btn-ghost" style="color:#FCA5A5;" data-ask-del="${def.id}" ${isSyncing ? 'disabled' : ''} title="Xóa ô lưu này">🗑️</button>`
                  }
                </div>
              </div>
            </div>`;
        }).join('')}
      </div>`
    : '';

  return `
    <div class="flex items-center justify-between gap-2 mb-3">
      <div>
        <h3 class="font-title text-gold-bright" style="font-size:18px;">☁️ Tài Khoản & Lưu Game Đám Mây</h3>
        <div class="text-muted" style="font-size:12px;">Dữ liệu được mã hóa & bảo vệ riêng tư theo tài khoản của bạn</div>
      </div>
      <button type="button" id="btnCloseCloudModal" class="btn btn-sm btn-ghost">✕</button>
    </div>
    ${alertHtml}
    ${verifyBanner}
    ${profileHeader}
    ${currentLocalBox}
    ${controlsBar}
    ${slotsHtml}
  `;
}

function wireModalEvents(overlay: HTMLElement): void {
  const closeBtn = overlay.querySelector('#btnCloseCloudModal');
  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      modalOpen = false;
      renderModal();
    });
  }

  overlay.querySelectorAll<HTMLElement>('[data-auth-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeAuthTab = (btn.dataset.authTab as AuthTab) || 'login';
      showForgotPassword = false;
      authErrorMsg = '';
      authInfoMsg = '';
      showProviderConsoleHint = false;
      renderModal();
    });
  });

  const openForgotBtn = overlay.querySelector('#btnOpenForgotPass');
  if (openForgotBtn) {
    openForgotBtn.addEventListener('click', () => {
      const typedEmail = (overlay.querySelector('#authLoginEmail') as HTMLInputElement)?.value?.trim() || '';
      if (typedEmail) pendingResetEmail = typedEmail;
      showForgotPassword = true;
      authErrorMsg = '';
      authInfoMsg = '';
      showProviderConsoleHint = false;
      renderModal();
    });
  }

  const backToLoginBtn = overlay.querySelector('#btnBackToLogin');
  if (backToLoginBtn) {
    backToLoginBtn.addEventListener('click', () => {
      const typedEmail = (overlay.querySelector('#authResetEmail') as HTMLInputElement)?.value?.trim() || '';
      if (typedEmail) pendingResetEmail = typedEmail;
      showForgotPassword = false;
      authErrorMsg = '';
      authInfoMsg = '';
      showProviderConsoleHint = false;
      renderModal();
    });
  }

  const googleBtn = overlay.querySelector('#btnAuthGoogle');
  if (googleBtn) googleBtn.addEventListener('click', () => void handleGoogleLogin());

  const facebookBtn = overlay.querySelector('#btnAuthFacebook');
  if (facebookBtn) facebookBtn.addEventListener('click', () => void handleFacebookLogin());

  const loginForm = overlay.querySelector<HTMLFormElement>('#cloudLoginForm');
  if (loginForm) {
    loginForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const email = (overlay.querySelector('#authLoginEmail') as HTMLInputElement)?.value || '';
      const pass = (overlay.querySelector('#authLoginPass') as HTMLInputElement)?.value || '';
      void handleEmailLogin(email, pass);
    });
  }

  const regForm = overlay.querySelector<HTMLFormElement>('#cloudRegisterForm');
  if (regForm) {
    regForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const name = (overlay.querySelector('#authRegName') as HTMLInputElement)?.value || '';
      const email = (overlay.querySelector('#authRegEmail') as HTMLInputElement)?.value || '';
      const pass = (overlay.querySelector('#authRegPass') as HTMLInputElement)?.value || '';
      const pass2 = (overlay.querySelector('#authRegPass2') as HTMLInputElement)?.value || '';
      void handleEmailRegister(name, email, pass, pass2);
    });
  }

  const resetForm = overlay.querySelector<HTMLFormElement>('#cloudResetForm');
  if (resetForm) {
    resetForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const email = (overlay.querySelector('#authResetEmail') as HTMLInputElement)?.value || '';
      pendingResetEmail = email.trim();
      void handlePasswordReset(email);
    });
  }

  const phoneSendForm = overlay.querySelector<HTMLFormElement>('#cloudPhoneSendForm');
  if (phoneSendForm) {
    phoneSendForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const code = (overlay.querySelector('#authPhoneCode') as HTMLSelectElement)?.value || '+84';
      const phone = (overlay.querySelector('#authPhoneNumber') as HTMLInputElement)?.value || '';
      const name = (overlay.querySelector('#authPhoneName') as HTMLInputElement)?.value || '';
      void handlePhoneSendOtp(code, phone, name);
    });
  }

  const phoneVerifyForm = overlay.querySelector<HTMLFormElement>('#cloudPhoneVerifyForm');
  if (phoneVerifyForm) {
    phoneVerifyForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const otp = (overlay.querySelector('#authPhoneOtp') as HTMLInputElement)?.value || '';
      void handlePhoneVerifyOtp(otp);
    });
  }

  const changePhoneBtn = overlay.querySelector('#btnPhoneChangeNumber');
  if (changePhoneBtn) {
    changePhoneBtn.addEventListener('click', () => {
      clearPhoneFlowState();
      authErrorMsg = '';
      authInfoMsg = '';
      renderModal();
    });
  }

  const resendOtpBtn = overlay.querySelector('#btnPhoneResendOtp');
  if (resendOtpBtn) {
    resendOtpBtn.addEventListener('click', () => {
      void handlePhoneSendOtp(pendingPhoneCountryCode, pendingPhoneRaw, pendingPhoneCoachName);
    });
  }

  const recheckBtn = overlay.querySelector('#btnRecheckVerify');
  if (recheckBtn) recheckBtn.addEventListener('click', () => void handleRecheckVerification());

  const resendBtn = overlay.querySelector('#btnResendVerify');
  if (resendBtn) resendBtn.addEventListener('click', () => void handleResendVerification());

  const logoutBtn = overlay.querySelector('#btnAuthLogout');
  if (logoutBtn) logoutBtn.addEventListener('click', () => void handleLogout());

  const startEditNameBtn = overlay.querySelector('#btnStartEditName');
  if (startEditNameBtn) {
    startEditNameBtn.addEventListener('click', () => {
      editingDisplayName = true;
      renderModal();
    });
  }

  const cancelEditNameBtn = overlay.querySelector('#btnCancelEditName');
  if (cancelEditNameBtn) {
    cancelEditNameBtn.addEventListener('click', () => {
      editingDisplayName = false;
      renderModal();
    });
  }

  const editNameForm = overlay.querySelector<HTMLFormElement>('#cloudEditNameForm');
  if (editNameForm) {
    editNameForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const inp = overlay.querySelector<HTMLInputElement>('#authEditNameInput');
      if (inp) void saveDisplayName(inp.value);
    });
  }

  const quickSaveBtn = overlay.querySelector('#btnQuickCloudSave');
  if (quickSaveBtn) {
    quickSaveBtn.addEventListener('click', () => void saveCurrentGameToSlot('slot_auto', { silent: false }));
  }

  const toggleSyncBtn = overlay.querySelector('#btnToggleAutoSync');
  if (toggleSyncBtn) {
    toggleSyncBtn.addEventListener('click', () => void toggleAutoCloudSync());
  }

  const refreshBtn = overlay.querySelector('#btnRefreshCloudSlots');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => void fetchCloudSaveSlots(true));
  }

  overlay.querySelectorAll<HTMLElement>('[data-save-slot]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const slotId = btn.dataset.saveSlot;
      if (slotId) void saveCurrentGameToSlot(slotId, { silent: false });
    });
  });

  overlay.querySelectorAll<HTMLElement>('[data-ask-load]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const slotId = btn.dataset.askLoad || null;
      if (!slotId) return;
      // If on Start Screen with no active game, load directly without extra confirm click
      if (!window.GameBridge?.hasActiveGame()) {
        void loadGameFromCloudSlot(slotId);
      } else {
        confirmingLoadSlotId = slotId;
        confirmingDeleteSlotId = null;
        renderModal();
      }
    });
  });

  overlay.querySelectorAll<HTMLElement>('[data-confirm-load]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const slotId = btn.dataset.confirmLoad;
      if (slotId) void loadGameFromCloudSlot(slotId);
    });
  });

  overlay.querySelectorAll<HTMLElement>('[data-ask-del]').forEach((btn) => {
    btn.addEventListener('click', () => {
      confirmingDeleteSlotId = btn.dataset.askDel || null;
      confirmingLoadSlotId = null;
      renderModal();
    });
  });

  overlay.querySelectorAll<HTMLElement>('[data-confirm-del]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const slotId = btn.dataset.confirmDel;
      if (slotId) void deleteCloudSlot(slotId);
    });
  });

  overlay.querySelectorAll<HTMLElement>('[data-cancel-confirm]').forEach((btn) => {
    btn.addEventListener('click', () => {
      confirmingDeleteSlotId = null;
      confirmingLoadSlotId = null;
      renderModal();
    });
  });

  overlay.querySelectorAll<HTMLElement>('[data-start-rename]').forEach((btn) => {
    btn.addEventListener('click', () => {
      renamingSlotId = btn.dataset.startRename || null;
      renderModal();
    });
  });

  overlay.querySelectorAll<HTMLElement>('[data-cancel-rename]').forEach((btn) => {
    btn.addEventListener('click', () => {
      renamingSlotId = null;
      renderModal();
    });
  });

  overlay.querySelectorAll<HTMLFormElement>('[data-rename-form]').forEach((form) => {
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const slotId = form.dataset.renameForm;
      const inp = form.querySelector('input');
      if (slotId && inp) void renameCloudSlot(slotId, inp.value);
    });
  });
}

function renderModal(): void {
  const overlay = ensureCloudModalHost();
  if (!modalOpen) {
    overlay.classList.add('hidden');
    overlay.innerHTML = '';
    resetRecaptchaVerifier();
    return;
  }

  overlay.classList.remove('hidden');
  overlay.innerHTML = `
    <div class="modal-box" style="max-width:580px;width:94vw;max-height:90vh;overflow-y:auto;">
      ${currentUser ? renderSignedInModalContent(currentUser) : renderSignedOutModalContent()}
    </div>`;
  wireModalEvents(overlay);
}

function renderAllUI(): void {
  renderStartAuthBar();
  renderTopAuthButton();
  if (modalOpen) renderModal();
}

// ==================== BOOTSTRAP & PUBLIC BRIDGE ====================
window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && modalOpen && !isSyncing && !isAuthBusy) {
    modalOpen = false;
    renderModal();
  }
});

onAuthStateChanged(auth, async (user) => {
  authReady = true;
  currentUser = user;
  userProfile = null;
  cloudSlots = {};
  lastSyncedHash = '';
  renderAllUI();

  if (user && isUserVerifiedForCloud(user)) {
    try {
      await ensureUserProfile(user);
      await fetchCloudSaveSlots(false);
    } catch {
      // Structured error already logged
    }
  }
});

window.CloudAuth = {
  openModal(initialTab: AuthTab = 'login') {
    if (!currentUser) {
      activeAuthTab = initialTab;
    }
    showForgotPassword = false;
    authErrorMsg = '';
    authInfoMsg = '';
    showProviderConsoleHint = false;
    confirmingDeleteSlotId = null;
    confirmingLoadSlotId = null;
    renamingSlotId = null;
    modalOpen = true;
    renderModal();
    if (isVerifiedSignedIn() && !isLoadingSlots) {
      void fetchCloudSaveSlots(false);
    }
  },
  closeModal() {
    modalOpen = false;
    renderModal();
  },
  onLocalSave(explicitNotify = false) {
    scheduleAutoCloudSync(explicitNotify);
  },
  async quickCloudSave() {
    if (!currentUser) {
      this.openModal('login');
      return;
    }
    await saveCurrentGameToSlot('slot_auto', { silent: false });
  },
  async loadLatestCloudSave() {
    const latest = getMostRecentCloudSlot();
    if (!latest) {
      toast('Chưa có bản lưu nào trên Đám mây!', '#F59E0B');
      return;
    }
    await loadGameFromCloudSlot(latest.slotId);
  },
  refreshUI() {
    renderAllUI();
  },
};

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => renderAllUI());
} else {
  renderAllUI();
}
