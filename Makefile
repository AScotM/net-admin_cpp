CXX ?= g++
CXXFLAGS ?= -O2 -Wall -Wextra -Wpedantic
SOURCES := $(wildcard src/*.cpp)
OBJECTS := $(SOURCES:src/%.cpp=build/%.o)

.PHONY: all clean test
all: net-admin

net-admin: $(OBJECTS)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

build/%.o: src/%.cpp src/monitor.hpp
	@mkdir -p build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++20 -c $< -o $@

test: net-admin build/netlink_test
	./build/netlink_test
	python3 test_cli.py ./net-admin
	python3 tests/test_monitor.py -v

clean:
	rm -f build/*.o net-admin

build/netlink_test: tests/netlink_test.cpp src/netlink.cpp build/common.o
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++20 $< build/common.o -o $@
