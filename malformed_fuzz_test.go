package acregexp

import "testing"

func FuzzCompileMalformed(f *testing.F) {
	for _, seed := range [][]byte{
		nil,
		[]byte("("),
		[]byte(`(?:`),
		[]byte(`\x`),
		[]byte(`(?P<`),
		[]byte(`(?=a)`),
		[]byte(`a{999999}`),
		[]byte(`\K|b`),
		[]byte{0xff, 0xfe, 0xfd},
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256 {
			raw = raw[:256]
		}
		flags := Flags(0)
		if len(raw) != 0 {
			if raw[0]&1 != 0 {
				flags |= FlagUTF8
			}
			if raw[0]&2 != 0 {
				flags |= FlagCaseless
			}
			if raw[0]&4 != 0 {
				flags |= FlagAllowEmpty
			}
			if raw[0]&8 != 0 {
				flags |= FlagLiteral
			}
			if raw[0]&16 != 0 {
				flags |= FlagMultiline
			}
		}
		if flags&FlagLiteral != 0 {
			flags &^= FlagMultiline
		}
		if flags&FlagUTF8 != 0 && flags&FlagLiteral == 0 {
			flags |= FlagUCP
		}
		mode := ModeBlock
		if len(raw) != 0 {
			switch raw[0] % 3 {
			case 1:
				mode = ModeStream
			case 2:
				mode = ModeVectored
			}
		}

		db, err := Compile([]Expression{{ID: 1, Pattern: string(raw), Flags: flags}},
			CompileOptions{
				Mode:                   mode,
				MaxStates:              1024,
				MaxACNodes:             4096,
				MaxPatternBytes:        256,
				MaxASTDepth:            64,
				MaxASTNodes:            512,
				MaxAlternationBranches: 64,
				MaxRepeatCount:         256,
				MaxCharClassRanges:     256,
			})
		if err != nil {
			return
		}
		handler := func(Match) error { return nil }
		switch mode {
		case ModeBlock:
			if err := db.Scan(raw, handler); err != nil {
				t.Fatal(err)
			}
		case ModeStream:
			stream, err := db.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if err := stream.Scan(raw, handler); err != nil {
				t.Fatal(err)
			}
			if err := stream.Close(handler); err != nil {
				t.Fatal(err)
			}
		case ModeVectored:
			mid := len(raw) / 2
			if err := db.ScanVectored([][]byte{raw[:mid], raw[mid:]}, handler); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzDeserializeMalformed(f *testing.F) {
	db, err := Compile([]Expression{{ID: 1, Pattern: `a(?:b|c)*`}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		f.Fatal(err)
	}
	wire, err := db.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wire)
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		db, err := Deserialize(data)
		if err != nil {
			_, _ = DeserializeWithOptions(data, DeserializeOptions{
				MaxBytes:            1 << 20,
				MaxStates:           2048,
				MaxPatterns:         256,
				MaxACNodes:          4096,
				MaxCombinationNodes: 2048,
				MaxCombinationDepth: 64,
				MaxLiteralBytes:     1 << 16,
			})
			return
		}
		_ = db.Info()
		_, _ = DeserializeWithOptions(data, DeserializeOptions{
			MaxBytes:            1 << 20,
			MaxStates:           2048,
			MaxPatterns:         256,
			MaxACNodes:          4096,
			MaxCombinationNodes: 2048,
			MaxCombinationDepth: 64,
			MaxLiteralBytes:     1 << 16,
		})
	})
}

func FuzzCompileSetMalformedLifecycle(f *testing.F) {
	for _, seed := range [][]byte{
		nil,
		[]byte(`a`),
		[]byte(`(?<name>a)`),
		[]byte(`(?|a|b)`),
		[]byte(`(?s:(a?)*?)`),
		[]byte(`\K|b`),
		[]byte(`(?=a)`),
		[]byte(`a{999999}`),
		[]byte{0xff, 0xfe, 0xfd},
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 192 {
			raw = raw[:192]
		}
		mode := ByteMode
		matchMode := FindAny
		data := raw
		if len(raw) > 0 {
			switch raw[0] & 7 {
			case 1:
				mode = UTF8Mode
				data = []byte("aé界\n")
			case 2:
				matchMode = FindAllNonOverlapping
			case 3:
				mode = UTF8Mode
				matchMode = FindAllNonOverlapping
				data = []byte("aé界\n")
			case 4:
				matchMode = FindAllOverlapping
			case 5:
				mode = UTF8Mode
				matchMode = FindAllOverlapping
				data = []byte("aé界\n")
			}
		}
		options := Options{
			InputMode:        mode,
			MatchMode:        matchMode,
			EnableDFA:        len(raw) > 0 && raw[0]&8 != 0,
			EnableWM:         len(raw) > 0 && raw[0]&16 != 0,
			DisablePrefilter: len(raw) > 0 && raw[0]&32 != 0,
			Limits: Limits{
				MaxGuardNodes:          128,
				MaxLiteralBytes:        1024,
				MaxProofStates:         2048,
				MaxNFAStates:           1024,
				MaxDFAStates:           128,
				MaxDFABytes:            1 << 20,
				MaxBufferedBytes:       1 << 16,
				MaxReplayBytes:         1 << 20,
				MaxCaptureBytes:        1 << 20,
				MaxPatternBytes:        256,
				MaxASTDepth:            64,
				MaxASTNodes:            512,
				MaxAlternationBranches: 64,
				MaxRepeatCount:         256,
				MaxCharClassRanges:     256,
			},
		}
		program, err := CompileSet([]Rule{{ID: 1, Expr: string(raw)}}, options)
		if err != nil {
			return
		}
		_ = program.Explain()
		_ = program.ScanCaptures(data, func(CaptureMatch) bool { return true })

		scanner := program.NewScanner()
		if scanner == nil {
			t.Fatal("CompileSet returned a nil scanner")
		}
		handler := func(Match) bool { return true }
		_ = scanner.ScanBytes(data, false, handler)
		_ = scanner.ScanBytes(nil, true, handler)
		scanner.Reset()
		_ = scanner.ScanBytes(data, true, handler)
		_ = scanner.Stats()

		captureScanner := program.NewCaptureScanner()
		if captureScanner == nil {
			t.Fatal("CompileSet returned a nil capture scanner")
		}
		mid := len(data) / 2
		_ = captureScanner.ScanBytes(data[:mid], false, nil)
		_ = captureScanner.ScanBytes(data[mid:], true, nil)
		captureScanner.Reset()
		_ = captureScanner.ScanBytes(data, true, nil)
	})
}
