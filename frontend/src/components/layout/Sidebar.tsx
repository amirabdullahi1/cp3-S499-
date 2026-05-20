import Link from 'next/link';

export default function Sidebar() {
  return (
    <aside className="w-64 bg-gray-100 min-h-screen p-4 border-r">
      <ul className="space-y-2">
        <li>
          <Link href="/threat-map" className="block p-2 hover:bg-gray-200 rounded">
            Threat Map
          </Link>
        </li>
        <li>
          <Link href="/admin" className="block p-2 hover:bg-gray-200 rounded">
            Settings / Admin
          </Link>
        </li>
      </ul>
    </aside>
  );
}
