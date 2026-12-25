import { metadataFor, StructuredData } from "@/lib/seo";
import { HomePage } from "@/views/home";

export const metadata = metadataFor();

export default function Page() {
	return (
		<>
			<StructuredData />
			<HomePage />
		</>
	);
}
