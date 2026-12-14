import { CENTRES } from "./world-dots.ts";

// Geography the management API cannot answer yet: no event carries a country, city or
// coordinates. Everything here is sample data, shown only by the sample backend and always
// marked "not wired". Addresses are documentation ranges (RFC 5737, RFC 3849) only.

export interface Place {
  country: string;
  zh: string;
  en: string;
}

const PLACES: Place[] = [
  { country: "CN", zh: "广东 深圳", en: "Shenzhen, CN" },
  { country: "NL", zh: "荷兰", en: "Netherlands" },
  { country: "US", zh: "美国", en: "United States" },
  { country: "DE", zh: "德国", en: "Germany" },
  { country: "SG", zh: "新加坡", en: "Singapore" },
  { country: "RU", zh: "俄罗斯", en: "Russia" },
  { country: "CN", zh: "浙江 杭州", en: "Hangzhou, CN" },
  { country: "BR", zh: "巴西", en: "Brazil" },
  { country: "JP", zh: "日本", en: "Japan" },
  { country: "GB", zh: "英国", en: "United Kingdom" },
  { country: "IN", zh: "印度", en: "India" },
  { country: "RO", zh: "罗马尼亚", en: "Romania" },
  { country: "KR", zh: "韩国", en: "South Korea" },
  { country: "VN", zh: "越南", en: "Vietnam" },
  { country: "ZA", zh: "南非", en: "South Africa" },
  { country: "CA", zh: "加拿大", en: "Canada" },
];

// A stable sample place for an address, so the same source always lands in the same spot.
export function samplePlace(ip: string): Place {
  let h = 0;
  for (let i = 0; i < ip.length; i++) h = (h * 31 + ip.charCodeAt(i)) >>> 0;
  return PLACES[h % PLACES.length] ?? PLACES[0]!;
}

export interface Source {
  ip: string;
  place: Place;
  lon: number;
  lat: number;
  count: number;
}

// Sources shown when there are no blocked events to place: fixed documentation addresses.
const FALLBACK: [string, number][] = [
  ["203.0.113.42", 310], ["198.51.100.23", 188], ["192.0.2.61", 142], ["203.0.113.130", 96], ["198.51.100.88", 71], ["192.0.2.14", 40], ["2001:db8::17", 22],
];

// Places the given sources (or the fallback) on the map. The country centre is nudged per
// address so two sources from one country do not sit on the same dot.
export function sampleSources(rows: { key: string; count: number }[]): Source[] {
  const list = rows.length ? rows : FALLBACK.map(([key, count]) => ({ key, count }));
  return list.map((r) => {
    const place = samplePlace(r.key);
    const c = CENTRES[place.country] ?? [0, 0];
    let h = 7;
    for (let i = 0; i < r.key.length; i++) h = (h * 17 + r.key.charCodeAt(i)) >>> 0;
    const jx = ((h % 100) / 100 - 0.5) * 6;
    const jy = (((h >> 8) % 100) / 100 - 0.5) * 4;
    return { ip: r.key, place, lon: c[0] + jx, lat: c[1] + jy, count: r.count };
  });
}

// Where the protected site is drawn; a configuration the API does not have yet.
export const SAMPLE_TARGET: { lon: number; lat: number } = { lon: 116.4, lat: 39.9 };
