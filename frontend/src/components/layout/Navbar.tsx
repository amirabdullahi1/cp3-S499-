import Link from 'next/link';

export default function Navbar() {
  return (
    <nav className="flex items-center justify-between p-4 bg-gray-800 text-white">
      <div className="text-xl font-bold">Security App</div>
      <div className="flex gap-4">
        <Link href="/threat-map">Threat Map</Link>
        <Link href="/admin">Admin</Link>
      </div>
    </nav>
  );
}
