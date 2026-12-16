import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { encodeBase64, decodeUTF8 } from "tweetnacl-util";
import * as api from "../api/client";
import { ConversationMiv, Desk, GetConversationResponse } from "../types";
import MivDetailWithContext from "./MivDetailWithContext";

jest.mock("../api/client");
jest.mock("@ckeditor/ckeditor5-build-classic", () => ({}));
jest.mock("@ckeditor/ckeditor5-react", () => ({
  CKEditor: ({
    data,
    onChange,
  }: {
    data: string;
    onChange: (event: unknown, editor: { getData: () => string }) => void;
  }) => (
    <textarea
      aria-label="Reply body"
      value={data}
      onChange={(event) =>
        onChange(event, { getData: () => event.target.value })
      }
    />
  ),
}));

const desk: Desk = {
  id: "1111111111",
  account_id: "account",
  public_key: "",
  name: "Me",
  created_at: "2026-01-01T00:00:00Z",
  auto_indent: false,
  font_family: "",
  font_size: "",
  line_height: "",
  default_salutation: "",
  default_closure: "",
};

const miv: ConversationMiv = {
  id: "message",
  conversation_id: "conversation",
  owner: desk.id,
  seq_no: 1,
  from: "2222222222",
  to: desk.id,
  arrow_to: desk.id,
  type: "MIV",
  subject: "Subject",
  body: encodeBase64(decodeUTF8("<p>Original café 😀</p>")),
  state: "PENDING",
  created_at: "2026-01-01T00:00:00Z",
  is_encrypted: false,
  is_ack: false,
  is_forgotten: false,
  deleted: false,
  via_index: 0,
  is_via_rejected: false,
};

const conversation: GetConversationResponse = {
  conversation: {
    id: "conversation",
    subject: "Subject",
    desk_id: desk.id,
    created_at: miv.created_at,
    updated_at: miv.created_at,
    miv_count: 1,
    is_archived: false,
  },
  mivs: [miv],
};

beforeEach(() => {
  jest.mocked(api.getConversation).mockResolvedValue(conversation);
  jest.mocked(api.listContacts).mockResolvedValue({ contacts: [], total: 0 });
});

it("sends a Unicode reply and displays the optimistic message correctly", async () => {
  const onReply = jest.fn(() => new Promise<void>(() => {}));
  render(
    <MivDetailWithContext
      miv={miv}
      currentDeskId={desk.id}
      currentDesk={desk}
      onReply={onReply}
    />
  );

  expect(await screen.findByText("Original café 😀")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Reply" }));
  const body = "<p>It’s a café 😀</p>";
  fireEvent.change(screen.getByLabelText("Reply body"), {
    target: { value: body },
  });
  fireEvent.click(screen.getByRole("button", { name: "Send Reply" }));

  expect(onReply).toHaveBeenCalledWith(body, false, []);
  fireEvent.click(screen.getByTitle("Message #2 - You"));
  expect(await screen.findByText("It’s a café 😀")).toBeInTheDocument();
});

it.each([
  ["Unicode", "Received — thank you 😀", "Received — thank you 😀"],
  ["default", "", "ACK - Conversation ended"],
])("sends and displays the %s ACK", async (_label, input, expected) => {
  const onReply = jest.fn(() => new Promise<void>(() => {}));
  render(
    <MivDetailWithContext
      miv={miv}
      currentDeskId={desk.id}
      currentDesk={desk}
      onReply={onReply}
    />
  );

  fireEvent.click(await screen.findByRole("button", { name: "Send ACK" }));
  fireEvent.change(
    screen.getByPlaceholderText("Optional: Type your acknowledgment message..."),
    { target: { value: input } }
  );
  fireEvent.click(screen.getByRole("button", { name: "Yes, Send ACK" }));

  expect(onReply).toHaveBeenCalledWith(expected, true);
  fireEvent.click(screen.getByTitle("Message #2 - You"));
  expect(await screen.findByText(expected)).toBeInTheDocument();
});
