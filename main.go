	if activeCmd != nil && activeCmd.Process != nil {
		_ = activeCmd.Process.Kill()
		_, _ = activeCmd.Process.Wait()
	}
	_ = exec.Command("killall", "-9", "xray-core").Run()
