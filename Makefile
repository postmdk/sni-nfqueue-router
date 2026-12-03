CXX        ?= g++
PKG_CONFIG ?= pkg-config

NFQ_CFLAGS := $(shell $(PKG_CONFIG) --cflags libnetfilter_queue 2>/dev/null)
NFQ_LIBS   := $(shell $(PKG_CONFIG) --libs libnetfilter_queue 2>/dev/null)
ifeq ($(strip $(NFQ_LIBS)),)
NFQ_LIBS   := -lnetfilter_queue -lnfnetlink
endif

CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic
CPPFLAGS += $(NFQ_CFLAGS)
LDFLAGS  ?=
LDLIBS   += $(NFQ_LIBS)

TARGET   := sni_router
SRCS     := src/main.cpp src/domain_matcher.cpp src/flow_assembler.cpp src/flow_assembler6.cpp src/l7_parser.cpp
OBJS     := $(SRCS:.cpp=.o)
DEPS     := $(OBJS:.o=.d)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

src/%.o: src/%.cpp
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

-include $(DEPS)

clean:
	rm -f $(OBJS) $(DEPS) $(TARGET)
