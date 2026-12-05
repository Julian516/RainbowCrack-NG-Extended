OBJS = Public.o ChainWalkContext.o ChainWalkSet.o CrackEngine.o HashAlgorithm.o HashSet.o HashRoutine.o MemoryPool.o RainbowCrack.o RainbowTableDump.o RainbowTableGenerate.o RainbowTableSort.o

all: rtgen rtdump rtsort rcrack argon2bench

# Build hacks for DragonFlyBSD (run "pkg install openssl" first)
LDFLAGS += -L/usr/local/lib

ChainWalkContext.o: ChainWalkContext.cpp ChainWalkContext.h Telemetry.h
	$(CXX) -c ChainWalkContext.cpp -I/usr/local/include -O3 -o ChainWalkContext.o

HashAlgorithm.o: HashAlgorithm.cpp HashAlgorithm.h Argon2idProfile.h
	$(CXX) -c HashAlgorithm.cpp -I/usr/local/include -O3 -o HashAlgorithm.o

HashRoutine.o: HashRoutine.cpp HashAlgorithm.h Argon2idProfile.h
RainbowTableGenerate.o: RainbowTableGenerate.cpp Argon2idProfile.h ChainWalkContext.h Telemetry.h
Telemetry.o: Telemetry.cpp Telemetry.h
RainbowTableGenerate.o Telemetry.o: CXXFLAGS += -std=c++17 -O3 -pthread
RainbowTableDump.o CrackEngine.o RainbowCrack.o: ChainWalkContext.h
CrackEngine.o: CrackEngine.cpp CrackEngine.h

RainbowCrack.o: RainbowCrack.cpp CrackEngine.h Argon2idProfile.h
	$(CXX) -c RainbowCrack.cpp -I/usr/local/include -O3 -o RainbowCrack.o

rtgen: $(OBJS) Telemetry.o
	$(CXX) -O3 -pthread $(LDFLAGS) Public.o ChainWalkContext.o HashAlgorithm.o HashRoutine.o RainbowTableGenerate.o Telemetry.o -lssl -lcrypto -largon2 -o rtgen

rtdump: $(OBJS)
	$(CXX) $(LDFLAGS) Public.o ChainWalkContext.o HashAlgorithm.o HashRoutine.o RainbowTableDump.o -lssl -lcrypto -largon2 -o rtdump

rtsort: $(OBJS)
	$(CXX) $(LDFLAGS) Public.o RainbowTableSort.o -o rtsort

argon2bench: Argon2idBench.cpp Argon2idProfile.h
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -O3 -I/usr/local/include $(LDFLAGS) Argon2idBench.cpp -largon2 -o $@

.PHONY: check-argon2id
check-argon2id: argon2bench rtgen rtdump rtsort rcrack
	./argon2bench all 1
	./rtgen argon2idm4t2p1 numeric 1 4 0 -bench 2
	python3 ../tests/check_argon2id.py

rcrack: $(OBJS)
	$(CXX) $(LDFLAGS) Public.o ChainWalkContext.o HashAlgorithm.o HashRoutine.o HashSet.o MemoryPool.o ChainWalkSet.o CrackEngine.o RainbowCrack.o -lssl -lcrypto -largon2 -o rcrack

clean:
	rm -f $(OBJS) Telemetry.o rtgen rtdump rtsort rcrack argon2bench

.PHONY: check-telemetry
check-telemetry: rtgen
	python3 ../tests/check_telemetry.py
