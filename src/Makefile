CXXFLAGS += -std=c++17 -O3 -pthread
CPPFLAGS += -I/usr/local/include
LDFLAGS += -L/usr/local/lib
LDLIBS += -lcrypto -largon2 -pthread

ENGINE = Public.o ChainWalkContext.o HashAlgorithm.o HashRoutine.o
RUNTIME = FileIntegrity.o RunMetrics.o TableProfile.o
SEARCH = CrackEngine.o HashSet.o MemoryPool.o ChainWalkSet.o

all: rtgen rtdump rtsort rcrack argon2bench

%.o: %.cpp
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

rtgen: RainbowTableGenerate.o Telemetry.o $(ENGINE) $(RUNTIME)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) $^ $(LDLIBS) -o $@

rtdump: RainbowTableDump.o $(ENGINE)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) $^ $(LDLIBS) -o $@

rtsort: RainbowTableSort.o Telemetry.o $(ENGINE) $(RUNTIME)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) $^ $(LDLIBS) -o $@

rcrack: RainbowCrack.o Corpus.o Telemetry.o $(ENGINE) $(RUNTIME) $(SEARCH)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) $^ $(LDLIBS) -o $@

argon2bench: Argon2idBench.cpp Argon2idProfile.h
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -O3 -I/usr/local/include $(LDFLAGS) Argon2idBench.cpp -largon2 -o $@

.PHONY: check-argon2id
check-argon2id: argon2bench rtgen rtdump rtsort rcrack
	./argon2bench all 1
	./rtgen argon2idm4t2p1 numeric 1 4 0 -bench 2
	python3 ../tests/check_argon2id.py

RuntimeTests.o: ../tests/RuntimeTests.cpp
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -I. -MMD -MP -c $< -o $@

runtime-tests: RuntimeTests.o FileIntegrity.o Public.o
	$(CXX) $(CXXFLAGS) $(LDFLAGS) $^ -lcrypto -o $@

.PHONY: check-runtime check-rtgen check-telemetry clean
check-runtime: all runtime-tests
	./runtime-tests .

check-telemetry: rtgen rtsort rcrack
	python3 ../tests/check_telemetry.py

check-rtgen: rtgen argon2bench check-telemetry
	./argon2bench all 1
	python3 ../tests/check_rtgen.py

clean:
	rm -f $(ENGINE) $(RUNTIME) $(SEARCH) Corpus.o RuntimeTests.o Rainbow*.o Telemetry.o *.d rtgen rtdump rtsort rcrack argon2bench runtime-tests

-include $(wildcard *.d)
