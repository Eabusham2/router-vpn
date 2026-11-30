package mobilemultihop

func importedNaiveH3DNS(graph, final map[string]any) error {
	return importedNaiveDNS(graph, final, "naive-h3", true)
}
