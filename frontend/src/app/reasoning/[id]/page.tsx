export default function Reasoning({ params }: { params: { id: string } }) {
  return (
    <div className="p-4">
      <h1 className="text-2xl font-bold">Reasoning Thread: {params.id}</h1>
      <p>Reasoning thread details will go here.</p>
    </div>
  );
}
