interface DisclosureListProps {
  items: string[];
}

export default function DisclosureList({
  items,
}: DisclosureListProps) {
  return (
    <ul className="disclosure-list">
      {items.length > 0 ? (
        items.map((item, index) => (
          <li key={`${item}-${index}`} className="disclosure-item">
            {item}
          </li>
        ))
      ) : (
        <li className="disclosure-empty">None</li>
      )}
    </ul>
  );
}